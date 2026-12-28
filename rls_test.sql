\set ON_ERROR_STOP on
set client_min_messages = notice;
create schema t; grant usage on schema t to anon, authenticated;
create table t.u (k text primary key, id uuid default gen_random_uuid());
grant select on t.u to authenticated;
insert into t.u (k) values ('root'),('admin'),('chief'),('mod'),('histed'),('alice'),('bob');
insert into auth.users (id, email, raw_user_meta_data) select id, k||'@x.test', jsonb_build_object('username', k||'_u') from t.u;
insert into public.user_roles (user_id, role_id, section_id)
select u.id, r.id, s.id from (values ('root','super_admin',null),('admin','administrator',null),
  ('chief','editor_in_chief',null),('mod','moderator',null),('histed','editor','history')) v(k,role,sec)
join t.u u on u.k = v.k join public.roles r on r.key = v.role left join public.sections s on s.slug = v.sec;

create function t.login(p text, aal text default 'aal1') returns void language sql as $$
  select set_config('request.jwt.claims', json_build_object('sub',(select id from t.u where k=p),'aal',aal)::text, false) $$;
create function t.ok(cond boolean, label text) returns void language plpgsql as $$
begin if cond is not true then raise exception 'ПРОВАЛ: %', label; end if; raise notice 'ok  %', label; end $$;
create function t.fails(q text, label text) returns void language plpgsql as $$
begin
  begin execute q; exception when others then raise notice 'ok  % (%)', label, sqlerrm; return; end;
  raise exception 'ПРОВАЛ, дію дозволено: %', label;
end $$;
create function t.rows(q text) returns bigint language plpgsql as $$
declare n bigint; begin execute q; get diagnostics n = row_count; return n; end $$;
create function t.sec(p text) returns uuid language sql as $$ select id from public.sections where slug = p $$;
grant execute on all functions in schema t to authenticated, anon;

set role anon;
select t.fails('select * from public.articles', 'гість не читає статті');
select t.fails('select * from public.profiles', 'гість не читає профілі');
reset role; set role authenticated;

select t.login('alice');
select t.fails($$insert into public.articles(section_id,slug,title,status) values (t.sec('history'),'x','x','published')$$, 'користувач не публікує напряму');
select t.fails($$insert into public.submissions(section_id,title,status) values (t.sec('history'),'x','approved')$$, 'користувач не схвалює сам');
select t.fails($$insert into public.user_roles(user_id,role_id) select auth.uid(), id from public.roles where key='administrator'$$, 'користувач не бере собі роль');
select t.fails($$update public.profiles set status='active' where id=auth.uid()$$, 'статус напряму не змінюється');
insert into public.submissions(section_id,title,slug,status) values (t.sec('history'),'Подія','podiia','submitted');
select t.login('bob');
select t.ok((select count(*)=0 from public.submissions), 'чужих пропозицій не видно');

select t.login('mod');
select t.ok(public.review_submission((select id from public.submissions), 'approved')='approved', 'модератор схвалює без публікації');
select t.fails($$select public.review_submission((select id from public.submissions),'published')$$, 'модератор не публікує');
select t.login('chief');
select t.ok(public.review_submission((select id from public.submissions), 'published')='published', 'головний редактор публікує');
select t.ok((select count(*)=1 from public.article_versions v join t.u u on u.id=v.changed_by where u.k='alice'), 'версія 1 записана з автором');

select t.login('alice');
insert into public.submissions(article_id,section_id,title,status) select id, t.sec('documents'), 'Стара правка','submitted' from public.articles where slug='podiia';
select t.ok((select section_id=t.sec('history') from public.submissions where title='Стара правка'), 'розділ пропозиції не підмінити');
select t.login('histed');
select t.ok(t.rows($$update public.articles set title='Подія 2' where slug='podiia'$$)=1, 'редактор історії змінює історію');
select t.fails($$insert into public.articles(section_id,slug,title) values (t.sec('documents'),'d','d')$$, 'редактор історії не пише в документи');
select t.login('chief');
select t.fails($$select public.review_submission((select id from public.submissions where title='Стара правка'),'approved'), public.review_submission((select id from public.submissions where title='Стара правка'),'published')$$, 'застаріла пропозиція не перезаписує статтю');
select public.restore_version((select id from public.articles where slug='podiia'), 1);
select t.ok((select title='Подія' and version=3 from public.articles where slug='podiia'), 'відновлення створює версію 3');
insert into public.articles(section_id,slug,title,status,publish_at) values (t.sec('news'),'soon','Скоро','published', now()+interval '1 day');
insert into public.articles(section_id,slug,title) values (t.sec('documents'),'secret','Чернетка');
select t.login('alice');
select t.ok((select count(*)=0 from public.articles where slug in ('soon','secret')), 'відкладене й чернетки приховані');
select t.ok(t.rows($$update public.articles set title='злам' where slug='podiia'$$)=0, 'користувач не редагує опубліковане');

select t.login('admin');
select t.fails($$select public.set_user_status((select id from t.u where k='bob'),'blocked')$$, 'адмін без 2FA не блокує');
select t.login('admin','aal2');
select t.fails($$select public.set_user_status((select id from t.u where k='root'),'blocked')$$, 'адмін не блокує головного');
select t.fails($$delete from public.user_roles where user_id=(select id from t.u where k='root')$$, 'адмін не забирає прав головного');
select t.fails($$insert into public.user_roles(user_id,role_id) select (select id from t.u where k='bob'), id from public.roles where key='super_admin'$$, 'адмін не створює головних');
select t.fails($$insert into public.role_permissions select r.id, p.id from public.roles r, public.permissions p where r.key='user' and p.code='content.publish'$$, 'адмін не змінює системні ролі');
select t.fails($$delete from public.audit_logs$$, 'журнал не видаляється');
insert into public.section_access select t.sec('military'), id from public.roles where key='moderator';
select public.set_user_status((select id from t.u where k='bob'),'blocked');
select t.login('bob');
select t.ok((select count(*)=0 from public.articles), 'заблокований нічого не читає');
select t.login('alice');
select t.ok((select count(*)=0 from public.sections where slug='military'), 'обмежений розділ прихований');
select t.fails($$insert into storage.objects(bucket_id,name) values ('media', auth.uid()::text||'/a.pdf')$$, 'користувач не завантажує файли');
select t.login('root','aal2');
select t.fails($$delete from public.user_roles where user_id=auth.uid() and role_id=(select id from public.roles where key='super_admin')$$, 'останній головний захищений');
reset role;
