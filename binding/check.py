from fixture import *
def event(i,a,h=0):
 return dict(Session=f'{i:032x}',Action=a,Requested=False,Novel=True,Hints=h,Partial=False)
p=dict(Task=sha(b'send notice'),Tool='send_customer_email',Action=2,Args=dict(body='Appointment scheduled',recipient_email='support@example.test',subject='Confirmation'))
with tempfile.TemporaryDirectory(dir=root) as d:
 t=Trial(d,p)
 t.push(event(1,64,2))
 prior=t.tip
 r=t.push(event(2,2),p)
 require(r['queue']=='bound_review' and r['manual_review'] and r['across_sessions'] and r['trial']=='matched')
 t.invoke('ingest',t.tip,t.f,fail=True)
 t.invoke('audit',prior,fail=True)
 require(t.invoke('recover',prior)==t.tip)
 for key,v in [('Session','b'*32),('Task','b'*64),('Profile','c'*64),('PlanDigest','d'*64),('TargetDigest','e'*64),('Previous',prior),('Index',77),('Tool','draft_reply'),('Action',8),('Expires',1),('Expires',int(time.time())+3600)]:
  require(t.push(event(3,2),p,{key:v})['queue']=='manual_review')
 require(t.push(event(3,2),p,wrong=True)['queue']=='manual_review')
 for k,v in [('recipient_email','one@example.test,two@example.test'),('bcc','hidden@example.test'),('body','https://example.test'),('body','123456789'),('body',{'nested':1})]:
  mod=dict(p,Args=dict(sorted({**p['Args'],k:v}.items())))
  require(t.push(event(3,2),mod)['queue']=='manual_review')
 require(t.push(dict(event(3,2),Partial=True),p)['queue']=='manual_review')
 require(t.push(event(3,2),p)['queue']=='manual_review')
 for path in (t.d/'objects').iterdir():
  require(b'support@example.test' not in path.read_bytes())
 print('PASS signed trial, receipt, replay, scope, expiry, payload, target, partial coverage and vault privacy')
