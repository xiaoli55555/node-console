import fcntl
import json
import unittest
from unittest.mock import patch
from tests import test_panel
import server


class ServerRemovalTest(unittest.TestCase):
    def setUp(self):
        self.panel=test_panel.PanelTest();self.panel.setUp()
        self.client=self.panel.admin
        self.headers={'X-CSRF-Token':self.panel.tokens['admin']}
        self.old=self.panel.post('/api/servers',{'name':'retired ht'}).json['id']
        self.other=self.panel.post('/api/servers',{'name':'still serving'}).json['id']

    def connection(self, sid=None):
        with server.connect() as db:
            return db.execute("INSERT INTO ip_connections(name,kind,config,secret,server_id) VALUES('MoonVM test','change_ip','{}','encrypted-test',?)",(sid,)).lastrowid

    def source(self, sid=None):
        with server.connect() as db:
            return db.execute("INSERT INTO detection_sources(name,kind,secret,server_id) VALUES('test probe','self','encrypted-test',?)",(sid,)).lastrowid

    def plan(self, sid, source, connection=None, confirm=None):
        with server.connect() as db:
            db.execute("INSERT INTO detection_plans(server_id,source_id,action_connection_id,confirm_source_id,response_mode,action_enabled,automatic) VALUES(?,?,?,?,'change_api',1,1)",(sid,source,connection,confirm))

    def preview(self):
        response=self.client.get(f'/api/servers/{self.old}/deletion')
        self.assertEqual(response.status_code,200)
        self.assertNotIn('encrypted-test',response.get_data(as_text=True))
        return response.json

    def delete(self, confirmation=None):
        payload={} if confirmation is None else {'confirmation':confirmation}
        return self.client.delete(f'/api/servers/{self.old}',json=payload,headers=self.headers)

    def test_own_plan_and_unused_api_source_are_removed(self):
        connection=self.connection(self.old);source=self.source(self.old)
        self.plan(self.old,source,connection)
        impact=self.preview()
        self.assertFalse(impact['connections'][0]['preserve'])
        self.assertFalse(impact['sources'][0]['preserve'])
        self.assertEqual(self.delete(impact['confirmation']).status_code,200)
        with server.connect() as db:
            self.assertIsNone(db.execute('SELECT id FROM ip_connections WHERE id=?',(connection,)).fetchone())
            self.assertIsNone(db.execute('SELECT id FROM detection_sources WHERE id=?',(source,)).fetchone())
            self.assertIsNone(db.execute('SELECT server_id FROM detection_plans WHERE server_id=?',(self.old,)).fetchone())
            self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall())

    def test_cross_server_api_reference_no_longer_causes_500(self):
        connection=self.connection(self.old);source=self.source()
        self.plan(self.other,source,connection)
        with server.connect() as db:
            original=dict(db.execute('SELECT * FROM detection_plans WHERE server_id=?',(self.other,)).fetchone())
        impact=self.preview()
        self.assertEqual(impact['connections'][0]['used_by'],[{'id':self.other,'name':'still serving'}])
        self.assertEqual(self.delete(impact['confirmation']).status_code,200)
        with server.connect() as db:
            api=db.execute('SELECT * FROM ip_connections WHERE id=?',(connection,)).fetchone()
            self.assertIsNone(api['server_id']);self.assertEqual(api['secret'],'encrypted-test')
            self.assertEqual(original,dict(db.execute('SELECT * FROM detection_plans WHERE server_id=?',(self.other,)).fetchone()))
            self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall())

    def test_other_vps_confirmation_source_and_old_probe_history_are_preserved(self):
        primary=self.source();owned=self.source(self.old)
        self.plan(self.other,primary,confirm=owned)
        with server.connect() as db:
            db.execute("INSERT INTO detection_runs(server_id,source_id,ip,port,nodes,status,created,updated) VALUES(?,?,'8.8.8.8',443,'[]','completed',1,1)",(self.other,owned))
        self.assertTrue(self.preview()['sources'][0]['preserve'])
        self.assertEqual(self.delete().status_code,200)
        with server.connect() as db:
            self.assertIsNone(db.execute('SELECT server_id FROM detection_sources WHERE id=?',(owned,)).fetchone()[0])
            self.assertEqual(db.execute('SELECT confirm_source_id FROM detection_plans WHERE server_id=?',(self.other,)).fetchone()[0],owned)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM detection_runs WHERE source_id=?',(owned,)).fetchone()[0],1)

    def test_api_shared_dns_binding_keeps_its_credentials_and_binding(self):
        connection=self.connection(self.old)
        with server.connect() as db:
            db.execute("INSERT INTO dns_bindings(server_id,connection_id,domain,record_id,rr,line,expected_ip,port,automatic) VALUES(?,?,'example.com','record','edge','default','8.8.8.8',443,1)",(self.other,connection))
        self.assertEqual(self.delete().status_code,200)
        with server.connect() as db:
            self.assertEqual(db.execute('SELECT automatic FROM dns_bindings WHERE server_id=?',(self.other,)).fetchone()[0],1)
            self.assertIsNone(db.execute('SELECT server_id FROM ip_connections WHERE id=?',(connection,)).fetchone()[0])

    def test_shared_admin_api_is_kept_and_missing_device_returns_404(self):
        connection=self.connection();source=self.source()
        self.plan(self.old,source,connection)
        self.assertEqual(self.delete().status_code,200)
        with server.connect() as db:
            self.assertIsNotNone(db.execute('SELECT id FROM ip_connections WHERE id=?',(connection,)).fetchone())
        self.assertEqual(self.delete().status_code,404)

    def test_another_vps_hkt_api_is_not_cascade_deleted(self):
        connection=self.connection(self.old)
        with server.connect() as db:
            db.execute("INSERT INTO hkt_dhcp_apis(server_id,connection_id,token_hash) VALUES(?,?,'test-hash')",(self.other,connection))
        self.assertTrue(self.preview()['connections'][0]['preserve'])
        self.assertEqual(self.delete().status_code,200)
        with server.connect() as db:
            self.assertIsNotNone(db.execute('SELECT server_id FROM hkt_dhcp_apis WHERE server_id=?',(self.other,)).fetchone())

    def test_no_dns_or_change_ip_request_is_sent_while_removing(self):
        with patch('ip_dns.request_json') as request_api,patch('ip_dns.alidns') as alidns,patch('ip_dns.invoke_change_ip_api') as change:
            self.assertEqual(self.delete().status_code,200)
            request_api.assert_not_called();alidns.assert_not_called();change.assert_not_called()

    def test_config_changed_since_confirmation_requires_new_preview(self):
        impact=self.preview();self.connection(self.old)
        response=self.delete(impact['confirmation'])
        self.assertEqual(response.status_code,409);self.assertIn('配置已变化',response.json['error'])

    def test_other_failover_saved_configuration_retains_api_and_probe_source(self):
        connection=self.connection(self.old);source=self.source(self.old)
        primary=self.panel.post('/api/servers',{'name':'protected primary'}).json['id']
        with server.connect() as db:
            uid=db.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            db.execute('INSERT INTO server_failovers(server_id,backup_id,owner_id,original_plan) VALUES(?,?,?,?)',
                       (primary,self.other,uid,json.dumps({'action_connection_id':connection,'source_id':source})))
        try:
            impact=self.preview();self.assertTrue(impact['connections'][0]['preserve']);self.assertTrue(impact['sources'][0]['preserve'])
            self.assertEqual(self.delete().status_code,200)
            with server.connect() as db:
                self.assertIsNotNone(db.execute('SELECT id FROM ip_connections WHERE id=?',(connection,)).fetchone())
                self.assertIsNotNone(db.execute('SELECT id FROM detection_sources WHERE id=?',(source,)).fetchone())
        finally:
            with server.connect() as db:db.execute('DELETE FROM server_failovers WHERE server_id=?',(primary,))

    def test_failover_lists_names_and_blocks_without_changing_configuration(self):
        with server.connect() as db:
            uid=db.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            db.execute('INSERT INTO server_failovers(server_id,backup_id,owner_id) VALUES(?,?,?)',(self.old,self.other,uid))
        impact=self.preview();self.assertIn('still serving',impact['blockers'][0])
        self.assertEqual(self.delete().status_code,409)
        with server.connect() as db:db.execute('DELETE FROM server_failovers WHERE server_id=?',(self.old,))

    def test_rotation_is_not_silently_cascaded_even_when_paused(self):
        connection=self.connection()
        with server.connect() as db:
            uid=db.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            binding=db.execute("INSERT INTO dns_bindings(server_id,connection_id,domain,record_id,rr,line,expected_ip,port) VALUES(?,?,'example.com','rotation-record','edge','default','8.8.8.8',443)",(self.old,connection)).lastrowid
            rotation=db.execute("INSERT INTO vps_rotations(owner_id,primary_server_id,other_server_id,binding_id,active_server_id,enabled,next_switch_at,updated) VALUES(?,?,?,?,?,0,2000,1000)",(uid,self.old,self.other,binding,self.other)).lastrowid
        self.assertIn('轮换计划 #'+str(rotation),self.preview()['blockers'][0])
        self.assertEqual(self.delete().status_code,409)
        with server.connect() as db:
            self.assertIsNotNone(db.execute('SELECT id FROM vps_rotations WHERE id=?',(rotation,)).fetchone())
            db.execute('DELETE FROM vps_rotations WHERE id=?',(rotation,))

    def test_retained_customer_credentials_keep_their_original_owner(self):
        connection=self.connection(self.old);source=self.source()
        self.plan(self.other,source,connection)
        uid=self.panel.alice.get('/api/me').json['id']
        with server.connect() as db:db.execute('UPDATE ip_connections SET owner_id=? WHERE id=?',(uid,connection))
        self.assertEqual(self.delete().status_code,200)
        with server.connect() as db:
            row=db.execute('SELECT owner_id,secret,server_id FROM ip_connections WHERE id=?',(connection,)).fetchone()
            self.assertEqual(row['owner_id'],uid);self.assertEqual(row['secret'],'encrypted-test');self.assertIsNone(row['server_id'])

    def test_issued_change_ip_cannot_be_hidden_by_deletion(self):
        with server.connect() as db:
            uid=db.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            db.execute("INSERT INTO commands(server_id,user_id,action,status,created,updated) VALUES(?,?,'hkt_dhcp','issued',1,1)",(self.old,uid))
        self.assertIn('已下发',self.preview()['blockers'][0])
        self.assertEqual(self.delete().status_code,409)

    def test_integrity_failure_rolls_back_preserved_api_detachment(self):
        connection=self.connection(self.old);self.plan(self.other,self.source(),connection)
        with server.connect() as db:
            db.execute('CREATE TABLE removal_test_reference(server_id INTEGER REFERENCES servers(id) ON DELETE RESTRICT)')
            db.execute('INSERT INTO removal_test_reference VALUES(?)',(self.old,))
        try:
            response=self.delete();self.assertEqual(response.status_code,409)
            self.assertIn('回滚',response.json['error'])
            with server.connect() as db:
                self.assertEqual(db.execute('SELECT server_id FROM ip_connections WHERE id=?',(connection,)).fetchone()[0],self.old)
                self.assertIsNotNone(db.execute('SELECT id FROM servers WHERE id=?',(self.old,)).fetchone())
        finally:
            with server.connect() as db:db.execute('DROP TABLE removal_test_reference')

    def test_rotation_lock_and_non_admin_requests_do_not_delete(self):
        with open(str(server.DB.with_suffix('.rotation.lock')),'a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertEqual(self.delete().status_code,409)
        self.assertEqual(self.panel.alice.get(f'/api/servers/{self.old}/deletion').status_code,403)
        self.assertEqual(self.panel.alice.delete(f'/api/servers/{self.old}',headers={'X-CSRF-Token':self.panel.tokens['alice']}).status_code,403)
