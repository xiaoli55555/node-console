"""Explicit, resumable cleanup of diagnostic archives, never operational state."""
import argparse
import os
from pathlib import Path
import sqlite3
import time

TABLES=('tcp_samples','rotation_report_samples','rotation_audit','vps_rotation_events',
        'rotation_dns_samples','rotation_dns_trials','rotation_recovery_timings')


def cleanup(db, batch=200, pause=0.05, report=print):
    if not 1<=batch<=1000:raise ValueError('batch must be between 1 and 1000')
    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    # Prevent new archival samples before deleting old ones. Live server metrics
    # and connection-count admission checks remain independent of this flag.
    with db:db.execute("INSERT INTO settings(key,value) VALUES('history_fault_only','1') ON CONFLICT(key) DO UPDATE SET value='1'")
    totals={}
    for table in TABLES:
        if table not in tables:continue
        maximum=db.execute('SELECT MAX(rowid) FROM '+table).fetchone()[0]
        deleted=0
        if maximum is not None:
            while True:
                with db:
                    count=db.execute('DELETE FROM '+table+' WHERE rowid IN (SELECT rowid FROM '+table+
                                     ' WHERE rowid<=? ORDER BY rowid LIMIT ?)',(maximum,batch)).rowcount
                deleted+=count
                db.execute('PRAGMA wal_checkpoint(PASSIVE)')
                if not count:break
                if deleted%10000==0:report(f'{table}: 已清理 {deleted} 条')
                if pause:time.sleep(pause)
        totals[table]=deleted;report(f'{table}: 完成，删除 {deleted} 条')
    if 'metric_points' in tables:
        count_total=0;cursor=0
        maximum=db.execute('SELECT COALESCE(MAX(rowid),0) FROM metric_points').fetchone()[0]
        while True:
            ids=[row[0] for row in db.execute('SELECT rowid FROM metric_points WHERE rowid>? AND rowid<=? '
                                            'AND tcp IS NOT NULL ORDER BY rowid LIMIT ?',(cursor,maximum,batch))]
            if not ids:break
            with db:
                count=db.execute('UPDATE metric_points SET tcp=NULL WHERE rowid IN ('+','.join('?' for _ in ids)+')',ids).rowcount
            cursor=ids[-1]
            count_total+=count
            db.execute('PRAGMA wal_checkpoint(PASSIVE)')
            if count_total%10000==0:report(f'metric_points: 已清除 {count_total} 个历史 TCP 值，其他指标保留')
            if pause:time.sleep(pause)
        totals['metric_points_tcp']=count_total
        report(f'metric_points: 清除 {count_total} 个历史 TCP 值，其他指标保留')
    # Carrier periods participate in IP time allowances: do not erase them while
    # any matching rotation still exists, even when it is currently paused.
    report('故障记录、IP 变化、资源曲线、配置及轮换执行计时均保留。')
    report('数据库空闲页可复用；本操作不执行 VACUUM，不保证数据库文件立即缩小。')
    return totals


def main():
    parser=argparse.ArgumentParser(description='分批清理旧轮换诊断档案与连续 TCP 历史，启用故障快照模式')
    parser.add_argument('--apply',action='store_true',help='实际清理；不指定时只显示范围')
    parser.add_argument('--batch',type=int,default=200)
    args=parser.parse_args()
    if not args.apply:
        print('将清理：'+', '.join(TABLES)+'；并清空旧资源曲线中的 TCP 列');print('不会删除配置、故障记录、IP 历史或 CPU/内存/流量曲线。实际执行请添加 --apply。');return
    path=Path(os.environ.get('DATA_DIR','/data'))/'panel.db'
    db=sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=10)
    try:
        db.execute('PRAGMA foreign_keys=ON')
        cleanup(db,batch=args.batch)
    except sqlite3.Error as exc:
        print('清理中止，当前批次已回滚；已完成批次保留，可释放空间后重新执行。错误：'+str(exc))
        raise SystemExit(1)
    finally:db.close()


if __name__=='__main__':main()
