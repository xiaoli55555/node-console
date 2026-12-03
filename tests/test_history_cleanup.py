import json
import sqlite3
import unittest
from unittest.mock import patch
import history_cleanup
import incident_history
import tcp_history
import rotation_insights
import network


class HistoryCleanupTest(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:');self.db.row_factory=sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.executescript('CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT);CREATE TABLE servers(id INTEGER PRIMARY KEY,metrics TEXT,seen INTEGER);')
        self.metrics={'public_ips':['8.8.8.8'],'tcp':42,'connections_sampled':1000}
        self.db.execute('INSERT INTO servers VALUES(1,?,1000)',(json.dumps(self.metrics),))
        tcp_history.initialize(self.db)

    def test_cleanup_is_batched_resumable_and_leaves_faults_settings_and_metrics(self):
        self.db.executescript('CREATE TABLE detection_incidents(id INTEGER PRIMARY KEY,evidence TEXT);INSERT INTO detection_incidents VALUES(1,\'{"tcp":42}\');CREATE TABLE vps_rotations(id INTEGER PRIMARY KEY,next_switch_at INTEGER);INSERT INTO vps_rotations VALUES(1,12345);CREATE TABLE rotation_carrier_periods(id INTEGER PRIMARY KEY,elapsed_s INTEGER);INSERT INTO rotation_carrier_periods VALUES(1,5678);CREATE TABLE rotation_report_samples(id INTEGER PRIMARY KEY,payload TEXT);')
        for i in range(9):
            self.db.execute("INSERT INTO tcp_samples(server_id,received_at,tcp,valid,reason,addresses,address_source,ports,context) VALUES(1,?,42,1,'','[]','interface','{}','[]')",(1000+i,))
            self.db.execute('INSERT INTO rotation_report_samples VALUES(?,?)',(i,'x'*1000))
        results=history_cleanup.cleanup(self.db,batch=2,pause=0,report=lambda _:None)
        self.assertEqual(results['tcp_samples'],9);self.assertEqual(results['rotation_report_samples'],9)
        self.assertTrue(tcp_history.fault_only(self.db))
        self.assertEqual(self.db.execute('SELECT evidence FROM detection_incidents').fetchone()[0],'{"tcp":42}')
        self.assertEqual(self.db.execute('SELECT next_switch_at FROM vps_rotations').fetchone()[0],12345)
        self.assertEqual(self.db.execute('SELECT elapsed_s FROM rotation_carrier_periods').fetchone()[0],5678)
        self.assertEqual(json.loads(self.db.execute('SELECT metrics FROM servers').fetchone()[0]),self.metrics)
        self.assertEqual(history_cleanup.cleanup(self.db,batch=2,pause=0,report=lambda _:None)['tcp_samples'],0)

    def test_fault_only_disables_archiving_but_not_fresh_tcp_gate(self):
        history_cleanup.cleanup(self.db,pause=0,report=lambda _:None)
        tcp_history.record(self.db,1,self.metrics,1000)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM tcp_samples').fetchone()[0],0)
        self.assertTrue(tcp_history.gate(self.db,1,self.metrics,1000,seen=1000)['valid'])
        self.assertFalse(tcp_history.gate(self.db,1,self.metrics,1046,seen=1046)['valid'])
        self.assertTrue(tcp_history.history(self.db,1,{'from':0},1000)['fault_only'])

    def test_fault_only_skips_rotation_diagnostic_reports_and_trials(self):
        history_cleanup.cleanup(self.db,pause=0,report=lambda _:None)
        from contextlib import contextmanager
        @contextmanager
        def connect():yield self.db
        # No rotation tables are needed because no archived statistics are built.
        with patch('rotation_insights.report_snapshot') as summarize:
            rotation_insights.collect_reports(connect,1000)
            rotation_insights.record_switch(self.db,1,{},'8.8.8.8','1.1.1.1',1,2,60)
            rotation_insights.record_progress(self.db,{}, {},1000)
            summarize.assert_not_called()

    def test_incident_tcp_is_frozen_and_missing_or_stale_never_becomes_zero(self):
        snapshot=incident_history.snapshot(self.db,1,'8.8.8.8',1000)
        self.assertEqual(snapshot['tcp']['count'],42);self.assertTrue(snapshot['tcp']['target_ip_matches'])
        self.metrics['tcp']=0;self.db.execute('UPDATE servers SET metrics=?',(json.dumps(self.metrics),))
        self.assertEqual(snapshot['tcp']['count'],42)
        self.assertEqual(incident_history.snapshot(self.db,1,'8.8.8.8',1000)['tcp']['count'],0)
        stale=incident_history.snapshot(self.db,1,'8.8.8.8',1046)['tcp']
        self.assertIsNone(stale['count']);self.assertFalse(stale['valid']);self.assertEqual(stale['reported_count'],0)
        unknown=incident_history.snapshot(self.db,99,'8.8.8.8',1000)['tcp']
        self.assertIsNone(unknown['count']);self.assertIsNone(unknown['reported_count'])
        self.assertFalse(incident_history.snapshot(self.db,1,'1.1.1.1',1000)['tcp']['target_ip_matches'])

    def test_cleanup_child_archives_do_not_violate_foreign_keys(self):
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.executescript('CREATE TABLE vps_rotation_events(id INTEGER PRIMARY KEY);CREATE TABLE rotation_audit(event_id INTEGER PRIMARY KEY REFERENCES vps_rotation_events(id) ON DELETE CASCADE);INSERT INTO vps_rotation_events VALUES(1);INSERT INTO rotation_audit VALUES(1);')
        history_cleanup.cleanup(self.db,batch=1,pause=0,report=lambda _:None)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM vps_rotation_events').fetchone()[0],0)
        self.assertFalse(self.db.execute('PRAGMA foreign_key_check').fetchall())

    def test_tcp_curve_values_are_cleared_without_removing_resource_curves(self):
        self.db.executescript('CREATE TABLE metric_points(server_id INTEGER,stamp INTEGER,cpu INTEGER,memory INTEGER,tcp INTEGER,udp INTEGER,rx_bps INTEGER,tx_bps INTEGER);INSERT INTO metric_points VALUES(1,1000,20,30,42,4,500,600);')
        history_cleanup.cleanup(self.db,batch=1,pause=0,report=lambda _:None)
        self.assertEqual(tuple(self.db.execute('SELECT * FROM metric_points').fetchone()),(1,1000,20,30,None,4,500,600))

    def test_fault_only_keeps_live_tcp_and_cpu_memory_bandwidth_sampling(self):
        self.db.executescript('CREATE TABLE metric_points(server_id INTEGER,stamp INTEGER,cpu INTEGER,memory INTEGER,tcp INTEGER,udp INTEGER,rx_bps INTEGER,tx_bps INTEGER,PRIMARY KEY(server_id,stamp));CREATE TABLE network_points(server_id INTEGER,stamp INTEGER,rx_bps INTEGER,tx_bps INTEGER,PRIMARY KEY(server_id,stamp));CREATE TABLE traffic_daily(server_id INTEGER,day TEXT,rx INTEGER,tx INTEGER,PRIMARY KEY(server_id,day));')
        history_cleanup.cleanup(self.db,pause=0,report=lambda _:None)
        metrics=dict(self.metrics,cpu_percent=20,memory_percent=30,udp=4)
        row=self.db.execute('SELECT * FROM servers WHERE id=1').fetchone()
        network.record_network(self.db,row,metrics,1000)
        self.assertEqual(metrics['tcp'],42)
        self.assertEqual(tuple(self.db.execute('SELECT cpu,memory,tcp,udp FROM metric_points').fetchone()),(20,30,None,4))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM network_points').fetchone()[0],1)
