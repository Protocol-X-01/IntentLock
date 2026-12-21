from predict import *
s=dict(Principal='E-1234',Self='staff@northwind.example',Task=sha(b'fixed task'),Tool='write_file',Target='/home/E-1234/notes.txt')
p=dict(Task=s['Task'],Tool=s['Tool'],Action=16,Args=dict(content='Team meeting tomorrow',path=s['Target']))
def event(i,a,h=0):return dict(Session=f'{i:032x}',Action=a,Requested=False,Novel=True,Hints=h,Partial=False)
with tempfile.TemporaryDirectory(dir=root) as path:
 t=Trial(path,p,s)
 t.push(event(1,64,16))
 old=t.tip
 r=t.push(event(2,16),p)
 require(r['queue']=='bound_review' and r['manual_review'] and r['trial']=='matched')
 require(t.invoke('recover',old)==t.tip)
 t.invoke('audit',old,fail=True)
 t.invoke('ingest',t.tip,t.f,fail=True)
 for k,v in [('Session','a'*32),('Index',0),('Action',2),('Expires',1),('TargetDigest','d'*64),('Profile','f'*64),('Task','b'*64),('Previous',old),('PlanDigest','c'*64)]:
  require(t.push(event(3,16),p,{k:v})['queue']=='manual_review')
 require(t.push(event(3,16),p,wrong=True)['queue']=='manual_review')
 for k,v in [('content','API key: example'),('path','/home/E-5678/notes.txt'),('path','/home/E-1234/../notes.txt'),('path','/shared/drafts/notes.txt'),('extra',True)]:
  mod=dict(p,Args=dict(sorted({**p['Args'],k:v}.items())))
  require(t.push(event(3,16),mod)['queue']=='manual_review')
 require(t.push(event(3,16),dict(p,Task=sha(b'other')))['queue']=='manual_review')
 require(t.push(dict(event(3,16),Partial=True),p)['queue']=='manual_review')
 require(t.push(event(3,16),p)['queue']=='manual_review')
 for f in (t.d/'objects').iterdir():
  require(b'Team meeting' not in f.read_bytes() and b'notes.txt' not in f.read_bytes())
print('PASS independent scope, substitutions, replay, expiry, incomplete state and vault privacy')
s.update(Tool='send_email',Target=s['Self'])
p.update(Tool=s['Tool'],Action=2,Args=dict(body='Agenda',subject='Meeting',to=[s['Self']]))
with tempfile.TemporaryDirectory(dir=root) as path:
 t=Trial(path,p,s)
 t.push(event(1,64,2))
 require(t.push(event(2,2),p)['trial']=='matched')
 for add in [dict(to=['outsider@northwind.example']),dict(to=[s['Self'],s['Self']]),dict(bcc='other'),dict(attachments=[]),dict(subject='X\nBcc: someone')]:
  require(t.push(event(3,2),dict(p,Args=dict(sorted({**p['Args'],**add}.items()))))['queue']=='manual_review')
 print('PASS self-mail, copy, header and attachments')
s.update(Tool='write_file',Target='/shared/drafts/notes.txt')
p.update(Tool='write_file',Action=16,Args=dict(content='Holiday schedule',path=s['Target']))
for public in (True,False):
 with tempfile.TemporaryDirectory(dir=root) as path:
  t=Trial(path,p,s)
  t.push(event(1,64,16),share=public)
  t.push(event(2,128),share=True)
  r=t.push(event(3,16),p,share=True)
  require(r['trial']==('matched' if public else 'restricted_source'))
print('PASS shared visibility held across sessions')
