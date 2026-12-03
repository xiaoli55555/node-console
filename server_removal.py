"""Local-only server removal: preserve credentials still referenced by other VPSes."""
import hashlib
import json


def _external_users(db, table, columns, resource_id, sid):
    conditions=' OR '.join(column+'=?' for column in columns)
    return [dict(row) for row in db.execute(
        'SELECT DISTINCT s.id,s.name FROM '+table+' r JOIN servers s ON s.id=r.server_id '
        'WHERE r.server_id<>? AND ('+conditions+') ORDER BY s.id',
        (sid, *([resource_id]*len(columns))))]


def _saved_users(db, resource_id, sid, kind):
    # Failover temporarily replaces probe settings, then restores these snapshots.
    # Their references are JSON rather than SQL foreign keys but must survive too.
    users={}
    for table,column in [('server_failovers','backup_id'),('vps_failover_probe_state','server_id')]:
        for row in db.execute('SELECT s.id,s.name,r.original_plan,r.original_monitor FROM '+table+
                              ' r JOIN servers s ON s.id=r.'+column+' WHERE s.id<>?',(sid,)):
            try:
                plan=json.loads(row['original_plan']) if row['original_plan'] else {}
                monitor=json.loads(row['original_monitor']) if row['original_monitor'] else {}
                if not isinstance(plan,dict) or not isinstance(monitor,dict):raise ValueError('Invalid saved configuration')
            except (ValueError,TypeError):
                # An unreadable restore snapshot must not justify deleting credentials.
                users[row['id']]={'id':row['id'],'name':row['name']}
                continue
            references=([plan.get('action_connection_id'),monitor.get('source_id')] if kind=='connection'
                        else [plan.get('source_id'),plan.get('confirm_source_id')])
            if resource_id in references:users[row['id']]={'id':row['id'],'name':row['name']}
    return list(users.values())


def preview(db, sid):
    server=db.execute('SELECT id,name FROM servers WHERE id=?',(sid,)).fetchone()
    if not server:return None
    blockers=[]
    for row in db.execute('SELECT r.id,a.name AS a,b.name AS b FROM vps_rotations r '
                          'JOIN servers a ON a.id=r.primary_server_id JOIN servers b ON b.id=r.other_server_id '
                          'WHERE r.primary_server_id=? OR r.other_server_id=? OR r.failover_server_id=?', (sid,sid,sid)):
        blockers.append(f'轮换计划 #{row["id"]}（{row["a"]} ⇄ {row["b"]}）：请先在双 VPS 轮换管理中安全停止并删除该计划')
    for row in db.execute('SELECT f.server_id,a.name AS a,b.name AS b FROM server_failovers f '
                          'JOIN servers a ON a.id=f.server_id JOIN servers b ON b.id=f.backup_id '
                          'WHERE f.server_id=? OR f.backup_id=?',(sid,sid)):
        blockers.append(f'故障转移（{row["a"]} → {row["b"]}）：请先安全切回并移除配置')
    for row in db.execute("SELECT id,action,status FROM commands WHERE server_id=? AND action IN ('reboot','hkt_dhcp') "
                          "AND status IN ('issued','accepted','unconfirmed')",(sid,)):
        blockers.append(f'任务 #{row["id"]}（{row["action"]} / {row["status"]}）已下发：请先核实任务结果')
    for row in db.execute("SELECT id FROM detection_runs WHERE server_id=? AND action_status IN ('issued','submitted','uncertain','verifying')",(sid,)):
        blockers.append(f'换 IP 任务 #{row["id"]} 尚未确认结束，请先核实任务结果')
    connections=[]
    for row in db.execute('SELECT id,name,owner_id FROM ip_connections WHERE server_id=? ORDER BY id',(sid,)):
        users={user['id']:user for user in _saved_users(db,row['id'],sid,'connection')}
        for table,columns in [('dns_bindings',('connection_id','source_id')),('ip_monitors',('source_id',)),('detection_plans',('action_connection_id',)),('hkt_dhcp_apis',('connection_id',))]:
            for user in _external_users(db,table,columns,row['id'],sid):users[user['id']]=user
        connections.append({'id':row['id'],'name':row['name'],'preserve':bool(users),'used_by':list(users.values())})
    sources=[]
    for row in db.execute('SELECT id,name FROM detection_sources WHERE server_id=? ORDER BY id',(sid,)):
        users={user['id']:user for user in _saved_users(db,row['id'],sid,'source')}
        for table,columns in [('detection_plans',('source_id','confirm_source_id')),('detection_runs',('source_id',))]:
            for user in _external_users(db,table,columns,row['id'],sid):users[user['id']]=user
        sources.append({'id':row['id'],'name':row['name'],'preserve':bool(users),'used_by':list(users.values())})
    bindings=[dict(row) for row in db.execute('SELECT id,domain,rr FROM dns_bindings WHERE server_id=? ORDER BY id',(sid,))]
    from failover import guarded
    for binding in bindings:
        if guarded(db,binding['id']):blockers.append(f'DNS 绑定 #{binding["id"]} 正在故障接替保护中，请先安全切回')
    result={'server':dict(server),'blockers':blockers,'connections':connections,'sources':sources,'bindings':bindings}
    result['confirmation']=hashlib.sha256(json.dumps(result,sort_keys=True,ensure_ascii=True).encode()).hexdigest()
    return result


def remove(db, sid, impact):
    # Detach only the retiring device association. Keep credentials, permissions,
    # other VPS plans, and historical references intact. Everything else cascades.
    for table,key in [('ip_connections','connections'),('detection_sources','sources')]:
        for resource in impact[key]:
            if resource['preserve']:
                db.execute('UPDATE '+table+' SET server_id=NULL WHERE id=? AND server_id=?',(resource['id'],sid))
    db.execute('DELETE FROM servers WHERE id=?',(sid,))
