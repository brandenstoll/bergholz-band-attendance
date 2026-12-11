const json=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
const sha=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))).map(b=>b.toString(16).padStart(2,'0')).join('');
const cookie=(name,req)=>req.headers.get('Cookie')?.split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1);
const goodDate=s=>/^\d{4}-\d{2}-\d{2}$/.test(s)&&!Number.isNaN(Date.parse(s+'T12:00:00Z'))&&new Date(s+'T12:00:00Z').toISOString().slice(0,10)===s;
const goodTime=s=>s===null||s===''||/^([01]\d|2[0-3]):[0-5]\d$/.test(s);
const emailOK=s=>/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s);
const owner=u=>u?.email?.toLowerCase()==='brandenstoll@gmail.com';
const admin=u=>u&&(owner(u)||u.role==='admin');
const leader=u=>u&&(admin(u)||u.role==='leader');
async function current(req,env){const token=cookie('band_session',req);if(!token)return null;return env.DB.prepare('SELECT m.* FROM sessions s JOIN members m ON m.id=s.member_id WHERE s.token_hash=? AND s.expires_at>? AND m.active=1').bind(await sha(token),Date.now()).first()}
async function body(req){try{return await req.json()}catch{return null}}
export async function onRequest({request,env,params}){
 const path='/'+(Array.isArray(params.path)?params.path:[params.path].filter(Boolean)).join('/');const method=request.method;
 try{
  if(!env.DB)return json({error:'Database binding unavailable'},503);
  if(!['GET','HEAD'].includes(method)){const origin=request.headers.get('Origin');if(origin&&origin!==new URL(request.url).origin)return json({error:'Invalid request origin'},403)}
  if(path==='/events'&&method==='GET'){const rows=await env.DB.prepare('SELECT * FROM events ORDER BY event_date,start_time,id').all();return json({events:rows.results})}
  if(path==='/me'&&method==='GET'){const u=await current(request,env);return json({user:u&&{id:u.id,name:u.display_name,email:u.email,role:owner(u)?'owner':u.role,section_id:u.section_id,section_confirmed:u.section_confirmed!==0}})}
  if(path==='/auth/request'&&method==='POST'){
   const data=await body(request);const normalized=String(data?.email||'').trim().toLowerCase();if(!emailOK(normalized))return json({error:'Valid email required'},400);
   const member=await env.DB.prepare('SELECT id FROM members WHERE email=? AND active=1').bind(normalized).first();
   if(member){if(!env.AUTH_SECRET||!env.RESEND_API_KEY||!env.MAIL_FROM)return json({error:'Email login is not configured'},503);
    const code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,'0');
    await env.DB.prepare('INSERT INTO login_codes(email,code_hash,expires_at,attempts) VALUES(?,?,?,0) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0').bind(normalized,await sha(code+':'+env.AUTH_SECRET),Date.now()+600000).run();
    const sent=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:`Bearer ${env.RESEND_API_KEY}`,'Content-Type':'application/json'},body:JSON.stringify({from:env.MAIL_FROM,to:[normalized],subject:'Bergholz Band sign-in code',text:`Your Bergholz Band sign-in code is ${code}. It expires in 10 minutes.`})});if(!sent.ok)return json({error:'Could not send code. Check your verified Resend sending domain and recipient.'},502);
   }return json({ok:true,message:'If your email is approved, a code has been sent.'});
  }
  if(path==='/auth/verify'&&method==='POST'){
   const data=await body(request);const normalized=String(data?.email||'').trim().toLowerCase();const record=await env.DB.prepare('SELECT * FROM login_codes WHERE email=?').bind(normalized).first();
   if(!record||record.expires_at<Date.now()||record.attempts>=5)return json({error:'Invalid or expired code'},401);
   await env.DB.prepare('UPDATE login_codes SET attempts=attempts+1 WHERE email=?').bind(normalized).run();
   if(!env.AUTH_SECRET||await sha(String(data?.code||'')+':'+env.AUTH_SECRET)!==record.code_hash)return json({error:'Invalid or expired code'},401);
   const member=await env.DB.prepare('SELECT id FROM members WHERE email=? AND active=1').bind(normalized).first();if(!member)return json({error:'Not authorized'},403);
   await env.DB.prepare('DELETE FROM login_codes WHERE email=?').bind(normalized).run();const token=Array.from(crypto.getRandomValues(new Uint8Array(32))).map(x=>x.toString(16).padStart(2,'0')).join('');
   await env.DB.prepare('INSERT INTO sessions(token_hash,member_id,expires_at) VALUES(?,?,?)').bind(await sha(token),member.id,Date.now()+30*86400000).run();
   return new Response(JSON.stringify({ok:true}),{headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':`band_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`}})
  }
  if(path==='/auth/logout'&&method==='POST'){const token=cookie('band_session',request);if(token)await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha(token)).run();return new Response(JSON.stringify({ok:true}),{headers:{'Content-Type':'application/json','Set-Cookie':'band_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0'}})}

  // Public gallery, administrator-only uploads; isolated R2 prefix.
  if(path==='/photos'&&method==='GET'){
    if(!env.DOCUMENTS)return json({error:'Photo storage unavailable'},503);
    const photos=[];let cursor;
    do{
      const page=await env.DOCUMENTS.list({prefix:'gallery/',include:['customMetadata'],limit:100,cursor});
      for(const o of page.objects)if(/^gallery\/[a-f0-9-]+\.(jpg|png|webp)$/.test(o.key))photos.push({id:o.key.slice(8),caption:o.customMetadata?.caption||'',uploaded:o.uploaded.toISOString()});
      cursor=page.truncated?page.cursor:undefined;
    }while(cursor);
    photos.sort((a,b)=>b.uploaded.localeCompare(a.uploaded));
    return json({photos});
  }
  if(path==='/photos'&&method==='POST'){
    if(!admin(await current(request,env)))return json({error:'Administrator access required'},403);
    if(!env.DOCUMENTS)return json({error:'Photo storage unavailable'},503);
    if(Number(request.headers.get('Content-Length'))>11*1024*1024)return json({error:'Maximum photo size is 10 MB'},413);
    const form=await request.formData(),file=form.get('file'),caption=String(form.get('caption')||'').trim();
    if(!(file instanceof File)||!file.size||file.size>10*1024*1024||caption.length>200)return json({error:'Select a photo up to 10 MB and a caption up to 200 characters'},400);
    const b=new Uint8Array(await file.slice(0,16).arrayBuffer());
    const jpg=b[0]===255&&b[1]===216&&b[2]===255;
    const png=[137,80,78,71,13,10,26,10].every((v,i)=>b[i]===v);
    const webp=String.fromCharCode(...b.slice(0,4))==='RIFF'&&String.fromCharCode(...b.slice(8,12))==='WEBP';
    const ext=jpg?'jpg':png?'png':webp?'webp':null;
    if(!ext)return json({error:'Only JPEG, PNG and WebP photos are supported'},400);
    const type=jpg?'image/jpeg':png?'image/png':'image/webp';
    await env.DOCUMENTS.put('gallery/'+crypto.randomUUID()+'.'+ext,file.stream(),{httpMetadata:{contentType:type},customMetadata:{caption}});
    return json({ok:true},201);
  }
  if(/^\/photos\/[a-f0-9-]+\.(jpg|png|webp)$/.test(path)&&method==='GET'){
    if(!env.DOCUMENTS)return json({error:'Photo storage unavailable'},503);
    const object=await env.DOCUMENTS.get('gallery/'+path.slice(8));
    if(!object)return json({error:'Photo not found'},404);
    const ext=path.split('.').pop();
    return new Response(object.body,{headers:{'Content-Type':ext==='jpg'?'image/jpeg':ext==='png'?'image/png':'image/webp','X-Content-Type-Options':'nosniff','Cache-Control':'public, max-age=3600'}});
  }
  const user=await current(request,env);if(!user)return json({error:'Sign in required'},401);

  if(path==='/profile'||path.startsWith('/profile/')){
    await env.DB.batch([
      env.DB.prepare('CREATE TABLE IF NOT EXISTS member_contact (member_id INTEGER PRIMARY KEY, phone TEXT NOT NULL DEFAULT \'\')'),
      env.DB.prepare('CREATE TABLE IF NOT EXISTS profile_email_codes (member_id INTEGER PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)')
    ]);
    if(path==='/profile'&&method==='GET'){
      const contact=await env.DB.prepare('SELECT phone FROM member_contact WHERE member_id=?').bind(user.id).first();
      return json({name:user.display_name,email:user.email,phone:contact?.phone||'',email_locked:owner(user)});
    }
    const d=await body(request);
    if(path==='/profile'&&method==='POST'){
      const name=String(d?.name||'').trim(),phone=String(d?.phone||'').trim();
      if(!name||name.length>100||phone.length>40||(phone&&!/^[0-9+(). xX-]+$/.test(phone)))return json({error:'Enter a valid name and phone number'},400);
      await env.DB.batch([env.DB.prepare('UPDATE members SET display_name=? WHERE id=?').bind(name,user.id),env.DB.prepare('INSERT INTO member_contact(member_id,phone) VALUES(?,?) ON CONFLICT(member_id) DO UPDATE SET phone=excluded.phone').bind(user.id,phone)]);
      return json({ok:true});
    }
    if(owner(user))return json({error:'Owner email is protected; contact the portal administrator'},403);
    const email=String(d?.email||'').trim().toLowerCase();
    if(!emailOK(email)||email.length>254||email===user.email.toLowerCase())return json({error:'Enter a different valid email address'},400);
    if(owner({email})||await env.DB.prepare('SELECT id FROM members WHERE lower(email)=? AND id<>?').bind(email,user.id).first())return json({error:'Email is unavailable'},409);
    if(!env.AUTH_SECRET||!env.RESEND_API_KEY||!env.MAIL_FROM)return json({error:'Email verification unavailable'},503);
    if(path==='/profile/email/request'&&method==='POST'){
      const previous=await env.DB.prepare('SELECT expires_at FROM profile_email_codes WHERE member_id=?').bind(user.id).first();
      if(previous&&previous.expires_at>Date.now()+540000)return json({error:'Wait one minute before requesting another code'},429);
      const code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,'0');
      const hash=await sha('profile:'+user.id+':'+email+':'+code+':'+env.AUTH_SECRET);
      await env.DB.prepare('INSERT INTO profile_email_codes(member_id,email,code_hash,expires_at,attempts) VALUES(?,?,?,?,0) ON CONFLICT(member_id) DO UPDATE SET email=excluded.email,code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0').bind(user.id,email,hash,Date.now()+600000).run();
      const sent=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:env.MAIL_FROM,to:[email],subject:'Verify your new Bergholz Band email',text:'Your email change code is '+code+'. It expires in 10 minutes.'})});
      if(!sent.ok)return json({error:'Unable to send verification code'},502);
      return json({ok:true});
    }
    if(path==='/profile/email/verify'&&method==='POST'){
      const hash=await sha('profile:'+user.id+':'+email+':'+String(d?.code||'')+':'+env.AUTH_SECRET);
      const attempt=await env.DB.prepare('UPDATE profile_email_codes SET attempts=attempts+1 WHERE member_id=? AND email=? AND expires_at>? AND attempts<5 RETURNING code_hash').bind(user.id,email,Date.now()).first();
      if(!attempt||attempt.code_hash!==hash)return json({error:'Invalid or expired code'},401);
      const result=await env.DB.batch([
        env.DB.prepare('UPDATE members SET email=? WHERE id=? AND email=? AND NOT EXISTS(SELECT 1 FROM members WHERE lower(email)=? AND id<>?) AND EXISTS(SELECT 1 FROM profile_email_codes WHERE member_id=? AND email=? AND code_hash=? AND expires_at>?)').bind(email,user.id,user.email,email,user.id,user.id,email,hash,Date.now()),
        env.DB.prepare('DELETE FROM profile_email_codes WHERE member_id=? AND code_hash=?').bind(user.id,hash)
      ]);
      if(!result[0].meta.changes)return json({error:'Email change could not be completed'},409);
      return json({ok:true});
    }
    return json({error:'Not found'},404);
  }
  if(path==='/social'||path.startsWith('/social/')){
    await env.DB.batch([
      env.DB.prepare("CREATE TABLE IF NOT EXISTS social_preferences (member_id INTEGER PRIMARY KEY, mention_email INTEGER NOT NULL DEFAULT 0)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS social_posts (id INTEGER PRIMARY KEY AUTOINCREMENT, member_id INTEGER NOT NULL, body TEXT NOT NULL, pinned INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS social_comments (id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL, member_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS social_reactions (post_id INTEGER NOT NULL, member_id INTEGER NOT NULL, reaction TEXT NOT NULL, PRIMARY KEY(post_id,member_id))")
    ]);
    if(path==='/social/preferences'&&method==='GET'){
      const pref=await env.DB.prepare("SELECT mention_email FROM social_preferences WHERE member_id=?").bind(user.id).first();
      const members=(await env.DB.prepare("SELECT id,display_name FROM members WHERE active=1 ORDER BY display_name").all()).results;
      return json({mention_email:!!pref?.mention_email,members});
    }
    if(path==='/social/preferences'&&method==='POST'){
      const d=await body(request);
      await env.DB.prepare("INSERT INTO social_preferences(member_id,mention_email) VALUES(?,?) ON CONFLICT(member_id) DO UPDATE SET mention_email=excluded.mention_email").bind(user.id,d?.mention_email===true?1:0).run();
      return json({ok:true});
    }
    async function notifyMentions(message){
      if(!env.RESEND_API_KEY||!env.MAIL_FROM)return;
      const ids=[...new Set([...message.matchAll(/@\[([^\]\n]+)\]\((\d+)\)/g)].map(m=>Number(m[2])))].filter(id=>id!==user.id).slice(0,20);
      for(const id of ids){
        try{
          const recipient=await env.DB.prepare("SELECT m.email FROM members m JOIN social_preferences p ON p.member_id=m.id WHERE m.id=? AND m.active=1 AND p.mention_email=1").bind(id).first();
          if(!recipient)continue;
          const sent=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:env.MAIL_FROM,to:[recipient.email],subject:'You were mentioned in Band Social',text:user.display_name+' mentioned you in Band Social. Sign in to view the conversation: https://crankuptheoompah.com/?view=social'})});
          if(!sent.ok)console.error('Mention email delivery failed',sent.status);
        }catch(e){console.error('Mention notification failed',e);}
      }
    }
    if(path==='/social'&&method==='GET'){
      const posts=(await env.DB.prepare("SELECT p.*,m.display_name FROM social_posts p JOIN members m ON m.id=p.member_id ORDER BY pinned DESC,p.id DESC LIMIT 50").all()).results;
      for(const p of posts){
        p.comments=(await env.DB.prepare("SELECT c.*,m.display_name FROM social_comments c JOIN members m ON m.id=c.member_id WHERE post_id=? ORDER BY c.id LIMIT 100").bind(p.id).all()).results;
        p.reactions=(await env.DB.prepare("SELECT reaction,COUNT(*) AS count FROM social_reactions WHERE post_id=? GROUP BY reaction").bind(p.id).all()).results;
        p.mine=(await env.DB.prepare("SELECT reaction FROM social_reactions WHERE post_id=? AND member_id=?").bind(p.id,user.id).first())?.reaction||null;
      }
      return json({posts,member_id:user.id,admin:!!admin(user)});
    }
    const d=await body(request);
    const message=String(d?.body||'').trim();
    if(path==='/social'&&method==='POST'){
      if(!message||message.length>4000)return json({error:'Enter a post up to 4000 characters'},400);
      await env.DB.prepare("INSERT INTO social_posts(member_id,body) VALUES(?,?)").bind(user.id,message).run();
      await notifyMentions(message);
      return json({ok:true});
    }
    const match=path.match(/^\/social\/(\d+)(?:\/(comment|reaction|pin))?$/);
    if(!match)return json({error:'Unknown social action'},404);
    const id=Number(match[1]),action=match[2];
    const post=await env.DB.prepare("SELECT * FROM social_posts WHERE id=?").bind(id).first();
    if(!post)return json({error:'Post not found'},404);
    if(action==='comment'&&method==='POST'){
      if(!message||message.length>1000)return json({error:'Enter a comment up to 1000 characters'},400);
      await env.DB.prepare("INSERT INTO social_comments(post_id,member_id,body) VALUES(?,?,?)").bind(id,user.id,message).run();
      await notifyMentions(message);
    }else if(action==='reaction'&&method==='POST'){
      const reaction=d?.reaction;
      if(reaction===null)await env.DB.prepare("DELETE FROM social_reactions WHERE post_id=? AND member_id=?").bind(id,user.id).run();
      else if(['like','love','laugh','celebrate'].includes(reaction))await env.DB.prepare("INSERT INTO social_reactions(post_id,member_id,reaction) VALUES(?,?,?) ON CONFLICT(post_id,member_id) DO UPDATE SET reaction=excluded.reaction").bind(id,user.id,reaction).run();
      else return json({error:'Invalid reaction'},400);
    }else if(action==='pin'&&method==='POST'&&admin(user)){
      await env.DB.prepare("UPDATE social_posts SET pinned=? WHERE id=?").bind(post.pinned?0:1,id).run();
    }else if(!action&&method==='DELETE'&&(admin(user)||post.member_id===user.id)){
      await env.DB.batch([env.DB.prepare("DELETE FROM social_comments WHERE post_id=?").bind(id),env.DB.prepare("DELETE FROM social_reactions WHERE post_id=?").bind(id),env.DB.prepare("DELETE FROM social_posts WHERE id=?").bind(id)]);
    }else if(!action&&method==='PATCH'&&post.member_id===user.id){
      if(!message||message.length>4000)return json({error:'Enter a post up to 4000 characters'},400);
      await env.DB.prepare("UPDATE social_posts SET body=? WHERE id=?").bind(message,id).run();
    }else return json({error:'Not authorized'},403);
    return json({ok:true});
  }

  if(path==='/documents' && method==='GET'){
  const rows=await env.DB.prepare(`
    SELECT id,event_id,title,filename,
           content_type,file_size,uploaded_at
    FROM event_documents
    ORDER BY uploaded_at DESC,id DESC
  `).all();

  return json({documents:rows.results});
}
  if(path==='/documents' && method==='POST'){
  if(!['admin','owner'].includes(user.role)){
    return json({error:'Administrator access required'},403);
  }

  const form=await request.formData();
  const event_id=Number(form.get('event_id'));
  const title=String(form.get('title')||'').trim();
  const file=form.get('file');

  if(!Number.isSafeInteger(event_id)||event_id<1){
    return json({error:'Select a valid event'},400);
  }

  if(!title||title.length>150){
    return json({error:'Enter a valid document title'},400);
  }

  if(!(file instanceof File)||file.size===0){
    return json({error:'Select a file'},400);
  }

  if(file.size>10*1024*1024){
    return json({error:'Maximum file size is 10 MB'},400);
  }

  const allowed={
    pdf:'application/pdf',
    doc:'application/msword',
    docx:'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    xls:'application/vnd.ms-excel',
    xlsx:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    txt:'text/plain'
  };

  const ext=file.name.split('.').pop().toLowerCase();
  const content_type=allowed[ext];

  if(!content_type){
    return json({error:'Unsupported file type'},400);
  }

  const event=await env.DB.prepare(
    'SELECT id FROM events WHERE id=?'
  ).bind(event_id).first();

  if(!event){
    return json({error:'Event not found'},404);
  }

  const object_key=`events/${event_id}/${crypto.randomUUID()}.${ext}`;

  await env.DOCUMENTS.put(object_key,file.stream(),{
    httpMetadata:{contentType:content_type}
  });

  try{
    await env.DB.prepare(`
      INSERT INTO event_documents
      (event_id,title,filename,object_key,
       content_type,file_size,uploaded_by)
      VALUES (?,?,?,?,?,?,?)
    `).bind(
      event_id,title,file.name,object_key,
      content_type,file.size,user.id
    ).run();
  }catch(e){
    await env.DOCUMENTS.delete(object_key);
    throw e;
  }

  return json({ok:true});
}
  if(path.startsWith('/documents/') && method==='GET'){
  const id=Number(path.split('/')[2]);

  if(!Number.isSafeInteger(id)||id<1){
    return json({error:'Invalid document ID'},400);
  }

  const doc=await env.DB.prepare(
    'SELECT * FROM event_documents WHERE id=?'
  ).bind(id).first();

  if(!doc){
    return json({error:'Document not found'},404);
  }

  const object=await env.DOCUMENTS.get(doc.object_key);

  if(!object){
    return json({error:'File not found'},404);
  }

  const filename=encodeURIComponent(doc.filename)
    .replace(/['()*]/g,c=>'%'+c.charCodeAt(0).toString(16));

  return new Response(object.body,{
    headers:{
      'Content-Type':doc.content_type,
      'Content-Disposition':`attachment; filename*=UTF-8''${filename}`,
      'Content-Length':String(object.size),
      'Cache-Control':'private, no-store',
      'X-Content-Type-Options':'nosniff'
    }
  });
}
  if(path.startsWith('/documents/') && method==='DELETE'){
  if(!['admin','owner'].includes(user.role)){
    return json({error:'Administrator access required'},403);
  }

  const id=Number(path.split('/')[2]);

  if(!Number.isSafeInteger(id)||id<1){
    return json({error:'Invalid document ID'},400);
  }

  const doc=await env.DB.prepare(
    'SELECT * FROM event_documents WHERE id=?'
  ).bind(id).first();

  if(!doc){
    return json({error:'Document not found'},404);
  }

  await env.DOCUMENTS.delete(doc.object_key);

  await env.DB.prepare(
    'DELETE FROM event_documents WHERE id=?'
  ).bind(id).run();

  return json({ok:true});
}
   if(path==='/me/section'&&method==='POST'){
  const d=await body(request);
  const section=Number(d?.section_id);
  const name=String(d?.display_name??'').trim();

  if(!name||name.length>100)
    return json({error:'Enter your full name'},400);

  if(!Number.isSafeInteger(section)||section<1)
    return json({error:'Choose a valid section'},400);

  const found=await env.DB.prepare(
    'SELECT id FROM sections WHERE id=?'
  ).bind(section).first();

  if(!found)
    return json({error:'Section not found'},404);

  if(user.section_confirmed!==0)
    return json({
      error:'Your profile is already confirmed. Contact an administrator to change it.'
    },403);

  await env.DB.prepare(
    'UPDATE members SET display_name=?,section_id=?,section_confirmed=1 WHERE id=? AND section_confirmed=0'
  ).bind(name,section,user.id).run();

  return json({ok:true});
}
   if(path==='/sections'&&method==='GET'){const rows=await env.DB.prepare('SELECT id,name FROM sections ORDER BY name').all();return json({sections:rows.results})}

  if(path==='/reports'&&method==='GET'){
    if(!user)return json({error:'Unauthorized'},401);
    if(!leader(user))return json({error:'Forbidden'},403);
    const all=admin(user)?1:0;
    if(!all&&!user.section_id)return json({error:'No section assigned'},403);
    const scope='m.active=1 AND m.section_confirmed=1 AND (?=1 OR m.section_id=?)';
    const roster=await env.DB.prepare('SELECT m.id,m.display_name,m.section_id,s.name AS section_name FROM members m LEFT JOIN sections s ON s.id=m.section_id WHERE '+scope+' ORDER BY m.display_name').bind(all,user.section_id).all();
    const events=await env.DB.prepare("SELECT id,title,event_type,event_date,start_time FROM events WHERE status='scheduled' ORDER BY event_date,start_time,id").all();
    const responses=await env.DB.prepare('SELECT a.event_id,a.member_id,a.response FROM attendance a JOIN members m ON m.id=a.member_id WHERE '+scope).bind(all,user.section_id).all();
    const verification=await env.DB.prepare('SELECT v.event_id,v.member_id,v.status FROM attendance_verification v JOIN members m ON m.id=v.member_id WHERE '+scope).bind(all,user.section_id).all();
    return json({members:roster.results,events:events.results,responses:responses.results,verification:verification.results,admin:!!all});
  }
  if(path==='/attendance'&&method==='GET'){
   const rows=await env.DB.prepare('SELECT a.event_id,a.member_id,a.response,m.display_name,m.section_id FROM attendance a JOIN members m ON m.id=a.member_id WHERE m.active=1 AND m.section_confirmed=1 AND (m.id=? OR (?=1 AND (m.section_id=? OR ?=1)))').bind(user.id,leader(user)?1:0,user.section_id,admin(user)?1:0).all();return json({attendance:rows.results})
  }
  if(path==='/attendance'&&method==='POST'){
    if(user.section_confirmed===0)return json({error:'Select your section before recording attendance'},403);
    const d=await body(request);if(!['yes','no','maybe'].includes(d?.response)||!Number.isInteger(d?.event_id))return json({error:'Invalid response'},400);
   const event=await env.DB.prepare("SELECT id FROM events WHERE id=? AND status='scheduled'").bind(d.event_id).first();if(!event)return json({error:'Event unavailable'},404);
   const targetId=d.member_id===undefined?user.id:Number(d.member_id);
   if(!Number.isSafeInteger(targetId)||targetId<1)return json({error:'Invalid member'},400);
   if(targetId!==user.id){
    if(!leader(user))return json({error:'Forbidden'},403);
    const target=await env.DB.prepare('SELECT section_id FROM members WHERE id=? AND active=1 AND section_confirmed=1').bind(targetId).first();
    if(!target||(!admin(user)&&(!user.section_id||target.section_id!==user.section_id)))return json({error:'Forbidden'},403);
   }
   await env.DB.prepare('INSERT INTO attendance(event_id,member_id,response) VALUES(?,?,?) ON CONFLICT(event_id,member_id) DO UPDATE SET response=excluded.response,updated_at=CURRENT_TIMESTAMP').bind(d.event_id,targetId,d.response).run();return json({ok:true})
  }
  if(path==='/attendance/verification'&&method==='GET'){
  if(!user)return json({error:'Unauthorized'},401);
  if(!leader(user))return json({error:'Forbidden'},403);

  const rows=await env.DB.prepare(`
    SELECT v.event_id,v.member_id,v.status,
           v.verified_by,v.verified_at,
           m.display_name,m.section_id
    FROM attendance_verification v
    JOIN members m ON m.id=v.member_id
    WHERE m.active=1
      AND (?=1 OR m.section_id=?)
    ORDER BY v.event_id,m.display_name
  `).bind(admin(user)?1:0,user.section_id).all();

  return json({verifications:rows.results});
}

if(path==='/attendance/verification'&&method==='POST'){
  if(!user)return json({error:'Unauthorized'},401);
  if(!leader(user))return json({error:'Forbidden'},403);

  const d=await body(request);
  const eventId=Number(d?.event_id);
  const memberId=Number(d?.member_id);
  const status=d?.status;

  if(!Number.isSafeInteger(eventId)||eventId<1||
     !Number.isSafeInteger(memberId)||memberId<1||
     !['present','no_show','unverified'].includes(status)){
    return json({error:'Invalid verification'},400);
  }

  const event=await env.DB.prepare(
    'SELECT id FROM events WHERE id=?'
  ).bind(eventId).first();

  if(!event)return json({error:'Event not found'},404);

  const member=await env.DB.prepare(`
    SELECT id,section_id
    FROM members
    WHERE id=? AND active=1
  `).bind(memberId).first();

  if(!member)return json({error:'Member not found'},404);

  if(!admin(user)&&
     (!user.section_id||member.section_id!==user.section_id)){
    return json({error:'Forbidden'},403);
  }

  if (status === 'unverified') {
    await env.DB.prepare(`
      DELETE FROM attendance_verification
      WHERE event_id=? AND member_id=?
    `).bind(eventId,memberId).run();

    return json({ok:true});
  }

  await env.DB.prepare(`
    INSERT INTO attendance_verification
      (event_id,member_id,status,verified_by)
    VALUES (?,?,?,?)
    ON CONFLICT(event_id,member_id)
    DO UPDATE SET
      status=excluded.status,
      verified_by=excluded.verified_by,
      verified_at=CURRENT_TIMESTAMP
  `).bind(eventId,memberId,status,user.id).run();

  return json({ok:true});
}
  if(path==='/members'&&method==='GET'){
   if(!user)return json({error:'Unauthorized'},401);
   
await env.DB.prepare("CREATE TABLE IF NOT EXISTS member_contact (member_id INTEGER PRIMARY KEY, phone TEXT NOT NULL DEFAULT '')").run();
const rows = await env.DB.prepare(
  `SELECT m.id, m.display_name, m.email, COALESCE(mc.phone,'') AS phone,
          m.section_id,
CASE
  WHEN m.section_confirmed = 1
  THEN s.name
  ELSE 'Not Selected'
END AS section_name,
          m.section_confirmed, m.role, m.active
   FROM members m
   LEFT JOIN sections s ON s.id = m.section_id
   LEFT JOIN member_contact mc ON mc.member_id = m.id
   WHERE m.active = 1
   ORDER BY m.display_name`
).all();
return json({members: rows.results});

  }
   if(path==='/members/bulk'&&method==='POST'){
    if(!admin(user))return json({error:'Forbidden'},403);
    const d=await body(request);
    if(!Array.isArray(d?.members)||d.members.length<1||d.members.length>100)return json({error:'Provide between 1 and 100 members'},400);
    const section=Number(user.section_id);
    if(!Number.isInteger(section)||section<1)return json({error:'Your account has no valid section'},400);
    const sec=await env.DB.prepare('SELECT id FROM sections WHERE id=?').bind(section).first();
    if(!sec)return json({error:'Section not found'},404);
    const cleaned=[],seen=new Set();
    for(let i=0;i<d.members.length;i++){
     const m = d.members[i];
const email = String(m?.email || '').trim().toLowerCase();
const name = String(m?.display_name || '').trim() || email.split('@')[0];

if (!emailOK(email) || !name || name.length > 100)
  return json({error: `Invalid name or email on entry ${i+1}; nothing was imported`}, 400);

     if(seen.has(email))return json({error:`Duplicate email on entry ${i+1}; nothing was imported`},400);
     seen.add(email);cleaned.push({name,email});
    }
    let added=0,skipped=0;const errors=[];
    for(const m of cleaned){
     try{
      const result=await env.DB.prepare("INSERT OR IGNORE INTO members(email,display_name,section_id,role,active,section_confirmed) VALUES(?,?,?,'member',1,0)").bind(m.email,m.name,section).run();
      if(result.meta?.changes===1)added++;else skipped++;
     }catch(e){console.error('Bulk member insert failed',e?.message||e);errors.push(`Could not add ${m.email}`)}
    }
    return json({ok:errors.length===0,added,skipped,errors});
   }
  if(path==='/members'&&method==='POST'){
   if(!admin(user))return json({error:'Forbidden'},403);const d=await body(request);const email=String(d?.email||'').trim().toLowerCase(),name=String(d?.display_name||'').trim();const section=Number(d?.section_id);
   if(!emailOK(email)||!name||name.length>100||!Number.isInteger(section)||section<1)return json({error:'Valid name, email and section required'},400);
   if(!admin(user)&&section!==user.section_id)return json({error:'Cannot add members to another section'},403);
   const sec=await env.DB.prepare('SELECT id FROM sections WHERE id=?').bind(section).first();if(!sec)return json({error:'Section not found'},404);
   const role=d?.role==='admin'&&owner(user)?'admin':d?.role==='leader'?'leader':'member';if(!admin(user)&&role==='leader')return json({error:'Only band admins can appoint section leaders'},403);
   try{await env.DB.prepare('INSERT INTO members(email,display_name,section_id,role,active) VALUES(?,?,?,?,1)').bind(email,name,section,role).run()}catch{return json({error:'That email address is already registered'},409)}return json({ok:true},201)
  }
  const memberMatch=path.match(/^\/members\/(\d+)$/);
  if(memberMatch&&method==='PATCH'){
   if(!admin(user))return json({error:'Forbidden'},403);const id=Number(memberMatch[1]);const target=await env.DB.prepare('SELECT * FROM members WHERE id=?').bind(id).first();if(!target)return json({error:'Member not found'},404);
   if(!owner(user)&&(owner(target)||target.role==='admin'))return json({error:'Only the owner can edit administrators'},403);
   if(!admin(user)&&target.section_id!==user.section_id)return json({error:'Forbidden'},403);
   const d=await body(request);const name=String(d?.display_name??target.display_name).trim();const email=String(d?.email??target.email).trim().toLowerCase();const active=d?.active===undefined?target.active:Number(d.active);const role=d?.role??target.role;const section=d?.section_id===undefined?target.section_id:Number(d.section_id);
   if(owner(target)&&(email!==target.email||!active||role!==target.role))return json({error:'Cannot change owner access'},403);
   if(!name||name.length>100||!emailOK(email)||![0,1].includes(active)||!['member','leader','admin'].includes(role)||!Number.isInteger(section))return json({error:'Invalid member details'},400);
   if(!admin(user)&&(role!==target.role||section!==target.section_id))return json({error:'Only band admins can change roles or sections'},403);
   if(!owner(user)&&role==='admin'&&target.role!=='admin')return json({error:'Additional band administrators must be provisioned separately'},403);
   if(id===user.id&&(!active||role!==user.role||section!==user.section_id))return json({error:'You cannot deactivate or change your own access'},400);
   const sec=await env.DB.prepare('SELECT id FROM sections WHERE id=?').bind(section).first();if(!sec)return json({error:'Section not found'},404);
   try{await env.DB.prepare('UPDATE members SET display_name=?,email=?,active=?,role=?,section_id=?,section_confirmed=1 WHERE id=?').bind(name,email,active,role,section,id).run()}catch{return json({error:'Email already in use'},409)}
   if(!active)await env.DB.prepare('DELETE FROM sessions WHERE member_id=?').bind(id).run();return json({ok:true})
  }
  if(path==='/events'&&method==='POST'){
   if(!admin(user))return json({error:'Forbidden'},403);const e=await body(request);if(!['rehearsal','performance'].includes(e?.event_type)||!goodDate(e?.event_date)||!String(e?.title||'').trim()||String(e.title).length>150||!goodTime(e.start_time??null))return json({error:'Invalid event details'},400);
   await env.DB.prepare('INSERT INTO events(title,event_type,event_date,start_time,location,notes) VALUES(?,?,?,?,?,?)').bind(e.title.trim(),e.event_type,e.event_date,e.start_time||null,String(e.location||'').trim()||null,String(e.notes||'').trim()||null).run();return json({ok:true},201)
  }
  const eventMatch=path.match(/^\/events\/(\d+)$/);
  if(eventMatch&&method==='PATCH'){
   if(!admin(user))return json({error:'Forbidden'},403);const id=Number(eventMatch[1]);const old=await env.DB.prepare('SELECT * FROM events WHERE id=?').bind(id).first();if(!old)return json({error:'Event not found'},404);
   const d=await body(request);const e={...old,...d};if(!['rehearsal','performance'].includes(e.event_type)||!goodDate(e.event_date)||!String(e.title||'').trim()||String(e.title).length>150||!goodTime(e.start_time??null)||!['scheduled','cancelled'].includes(e.status))return json({error:'Invalid event details'},400);
   await env.DB.prepare('UPDATE events SET title=?,event_type=?,event_date=?,start_time=?,location=?,notes=?,status=? WHERE id=?').bind(e.title.trim(),e.event_type,e.event_date,e.start_time||null,String(e.location||'').trim()||null,String(e.notes||'').trim()||null,e.status,id).run();return json({ok:true})
  }if(eventMatch && method === 'DELETE'){
  if(!owner(user)){
    return json({error:'Owner access required'},403);
  }

  const id = Number(eventMatch[1]);

  const event = await env.DB.prepare(
    'SELECT id,status FROM events WHERE id=?'
  ).bind(id).first();

  if(!event){
    return json({error:'Event not found'},404);
  }

  if(event.status !== 'cancelled'){
    return json({error:'Only cancelled events can be deleted'},400);
  }

  const results = await env.DB.batch([
  env.DB.prepare(
    "DELETE FROM attendance_verification WHERE event_id=? AND EXISTS (SELECT 1 FROM events WHERE id=? AND status='cancelled')"
  ).bind(id,id),

  env.DB.prepare(
    "DELETE FROM attendance WHERE event_id=? AND EXISTS (SELECT 1 FROM events WHERE id=? AND status='cancelled')"
  ).bind(id,id),

  env.DB.prepare(
    "DELETE FROM events WHERE id=? AND status='cancelled'"
  ).bind(id)
]);

if(!results[2].meta.changes){
    return json({error:'Event was not deleted'},409);
  }

  return json({ok:true});
}
  return json({error:'Not found'},404);
 }catch(e){console.error('Bergholz API failure',method,path,e?.message||e);return json({error:'Request failed'},500)}
}
