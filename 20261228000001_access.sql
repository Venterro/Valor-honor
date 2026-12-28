-- Valor Honor: користувачі, ролі, дозволи, розділи, журнал
create schema if not exists extensions;
create extension if not exists pg_trgm with schema extensions;
create extension if not exists postgis with schema extensions;
create schema if not exists private;

create type public.user_status as enum ('active','blocked','deactivated');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique check (char_length(username) between 3 and 41),
  display_name text, bio text, avatar_path text,
  status public.user_status not null default 'active',
  terms_accepted_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table public.roles (
  id uuid primary key default gen_random_uuid(),
  key text not null unique, name text not null,
  is_system boolean not null default false,
  created_at timestamptz not null default now()
);
create table public.permissions (
  id uuid primary key default gen_random_uuid(),
  code text not null unique, description text not null,
  requires_mfa boolean not null default false
);
create table public.role_permissions (
  role_id uuid not null references public.roles on delete cascade,
  permission_id uuid not null references public.permissions on delete cascade,
  primary key (role_id, permission_id)
);
create table public.sections (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid references public.sections on delete restrict,
  slug text not null unique check (slug ~ '^[a-z0-9-]+$'),
  title text not null, description text, icon text, cover_path text,
  template text not null default 'list',
  position int not null default 0,
  is_hidden boolean not null default false,
  author_id uuid default auth.uid() references public.profiles on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (parent_id is distinct from id)
);
-- Якщо для розділу немає рядків, його бачать усі активні користувачі
create table public.section_access (
  section_id uuid not null references public.sections on delete cascade,
  role_id uuid not null references public.roles on delete cascade,
  primary key (section_id, role_id)
);
-- section_id = null: роль діє всюди; інакше лише в розділі та його підрозділах
create table public.user_roles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles on delete cascade,
  role_id uuid not null references public.roles on delete cascade,
  section_id uuid references public.sections on delete cascade,
  created_at timestamptz not null default now(),
  unique nulls not distinct (user_id, role_id, section_id)
);
create table public.audit_logs (
  id bigint generated always as identity primary key,
  actor_id uuid, action text not null, table_name text not null,
  record_id text, old_data jsonb, new_data jsonb,
  created_at timestamptz not null default now()
);

-- Допоміжні функції (схема private не доступна через API)
create function private.is_active() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and status = 'active')
$$;

create function private.has_mfa() returns boolean
language sql stable set search_path = '' as $$
  select coalesce(auth.jwt() ->> 'aal', '') = 'aal2'
$$;

create function private.holds_super(p_user uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.user_roles ur join public.roles r on r.id = ur.role_id
                 where ur.user_id = p_user and r.key = 'super_admin')
$$;

create function private.is_super_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select private.is_active() and private.has_mfa() and private.holds_super(auth.uid())
$$;

create function private.has_permission(p_code text, p_section uuid default null) returns boolean
language sql stable security definer set search_path = '' as $$
  with recursive up as (
    select id, parent_id from public.sections where id = p_section
    union
    select s.id, s.parent_id from public.sections s join up on s.id = up.parent_id
  )
  select private.is_active() and exists (
    select 1 from public.user_roles ur
    join public.role_permissions rp on rp.role_id = ur.role_id
    join public.permissions p on p.id = rp.permission_id
    where ur.user_id = auth.uid() and p.code = p_code
      and (not p.requires_mfa or private.has_mfa())
      and (ur.section_id is null or ur.section_id in (select id from up)))
$$;

create function private.can_view_section(p_section uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  with recursive up as (
    select id, parent_id, is_hidden from public.sections where id = p_section
    union
    select s.id, s.parent_id, s.is_hidden from public.sections s join up on s.id = up.parent_id
  )
  select private.is_active() and (
    private.has_permission('sections.manage')
    or private.has_permission('content.edit', p_section)
    or not exists (
      select 1 from up where up.is_hidden or (
        exists (select 1 from public.section_access a where a.section_id = up.id)
        and not exists (select 1 from public.section_access a
                        join public.user_roles ur on ur.role_id = a.role_id
                        where a.section_id = up.id and ur.user_id = auth.uid()))))
$$;

-- Захист головного адміністратора та від підвищення власних прав
create function private.other_active_super(p_user uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles p
                 where p.id <> p_user and p.status = 'active' and private.holds_super(p.id))
$$;

create function private.guard_user_roles() returns trigger
language plpgsql security definer set search_path = '' as $$
declare v public.user_roles; v_key text;
begin
  if tg_op = 'DELETE' then v := old; else v := new; end if;
  select key into v_key from public.roles where id = v.role_id;
  if v_key = 'super_admin' then
    if v.section_id is not null then raise exception 'Роль super_admin не обмежується розділом'; end if;
    if tg_op <> 'INSERT' and not private.other_active_super(v.user_id) then
      raise exception 'Не можна забрати права в останнього головного адміністратора';
    end if;
  end if;
  -- auth.uid() is null: SQL Editor або серверний ключ
  if auth.uid() is not null and not private.is_super_admin() then
    if v_key = 'super_admin' or private.holds_super(v.user_id) then
      raise exception 'Ролі головного адміністратора змінює лише головний адміністратор';
    end if;
    if v.user_id = auth.uid() then raise exception 'Не можна змінювати власні ролі'; end if;
    if exists (select 1 from public.role_permissions rp join public.permissions p on p.id = rp.permission_id
               where rp.role_id = v.role_id and not private.has_permission(p.code, v.section_id)) then
      raise exception 'Не можна призначати роль із правами, яких у вас немає';
    end if;
  end if;
  if tg_op = 'DELETE' then return old; end if;
  return new;
end $$;
create trigger guard before insert or update or delete on public.user_roles
  for each row execute function private.guard_user_roles();

create function private.guard_roles() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'DELETE' and old.is_system then raise exception 'Системну роль не можна видалити'; end if;
  if auth.uid() is not null and tg_op = 'UPDATE' and old.is_system and not private.is_super_admin() then
    raise exception 'Системну роль змінює лише головний адміністратор';
  end if;
  if tg_op = 'DELETE' then return old; end if;
  return new;
end $$;
create trigger guard before update or delete on public.roles
  for each row execute function private.guard_roles();

create function private.guard_role_permissions() returns trigger
language plpgsql security definer set search_path = '' as $$
declare v public.role_permissions;
begin
  if tg_op = 'DELETE' then v := old; else v := new; end if;
  if auth.uid() is not null and not private.is_super_admin() then
    if exists (select 1 from public.roles where id = v.role_id and is_system) then
      raise exception 'Дозволи системних ролей змінює лише головний адміністратор';
    end if;
    if not private.has_permission((select code from public.permissions where id = v.permission_id)) then
      raise exception 'Не можна надавати чи забирати дозвіл, якого у вас немає';
    end if;
  end if;
  if tg_op = 'DELETE' then return old; end if;
  return new;
end $$;
create trigger guard before insert or update or delete on public.role_permissions
  for each row execute function private.guard_role_permissions();

create function private.guard_profile_status() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.status <> old.status and new.status <> 'active' and private.holds_super(old.id) then
    if auth.uid() is not null and not private.is_super_admin() then
      raise exception 'Головного адміністратора не можна заблокувати';
    end if;
    if not private.other_active_super(old.id) then
      raise exception 'Не можна заблокувати останнього головного адміністратора';
    end if;
  end if;
  new.updated_at := now();
  return new;
end $$;
create trigger guard before update on public.profiles
  for each row execute function private.guard_profile_status();

create function public.set_user_status(p_user uuid, p_status public.user_status) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not private.has_permission('users.manage') then raise exception 'Недостатньо прав'; end if;
  update public.profiles set status = p_status where id = p_user;
  if not found then raise exception 'Користувача не знайдено'; end if;
end $$;

create function private.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
declare v_name text := left(trim(coalesce(new.raw_user_meta_data ->> 'username', '')), 32);
begin
  if char_length(v_name) < 3 then v_name := 'user'; end if;
  if v_name = 'user' or exists (select 1 from public.profiles where username = v_name) then
    v_name := v_name || '-' || left(replace(new.id::text, '-', ''), 8);
  end if;
  insert into public.profiles (id, username, terms_accepted_at) values
    (new.id, v_name, case when new.raw_user_meta_data ->> 'terms_accepted' = 'true' then now() end);
  insert into public.user_roles (user_id, role_id)
    select new.id, id from public.roles where key = 'user';
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function private.handle_new_user();

create function private.audit() returns trigger
language plpgsql security definer set search_path = '' as $$
declare o jsonb; n jsonb;
begin
  if tg_op <> 'INSERT' then o := to_jsonb(old); end if;
  if tg_op <> 'DELETE' then n := to_jsonb(new); end if;
  insert into public.audit_logs (actor_id, action, table_name, record_id, old_data, new_data)
  values (auth.uid(), tg_op, tg_table_name,
          coalesce(n ->> 'id', o ->> 'id', n ->> 'article_id', o ->> 'article_id',
                   n ->> 'role_id', o ->> 'role_id', n ->> 'section_id', o ->> 'section_id', n ->> 'key', o ->> 'key'),
          o, n);
  return null;
end $$;

-- Початкові ролі та дозволи
insert into public.roles (key, name, is_system) values
 ('super_admin','Super Admin',true), ('administrator','Administrator',true),
 ('editor_in_chief','Editor-in-Chief',true), ('editor','Editor',true),
 ('moderator','Moderator',true), ('author','Author',true), ('user','User',true);
insert into public.permissions (code, description, requires_mfa) values
 ('content.create','Створювати чернетки',false),
 ('content.edit','Редагувати чужі чернетки',false),
 ('content.publish','Публікувати та змінювати опубліковане',false),
 ('content.delete','Видаляти матеріали',false),
 ('submissions.create','Надсилати пропозиції',false),
 ('submissions.review','Модерувати пропозиції',false),
 ('sections.manage','Керувати розділами, меню, типами',true),
 ('settings.manage','Керувати налаштуваннями',true),
 ('users.manage','Керувати користувачами',true),
 ('roles.manage','Керувати ролями',true),
 ('audit.read','Читати журнал дій',true);
insert into public.role_permissions (role_id, permission_id)
select r.id, p.id from public.roles r join public.permissions p on
     r.key in ('super_admin','administrator')
  or (r.key = 'editor_in_chief' and p.code in ('content.create','content.edit','content.publish','content.delete','submissions.create','submissions.review'))
  or (r.key = 'editor' and p.code in ('content.create','content.edit','content.publish','submissions.create'))
  or (r.key = 'moderator' and p.code in ('submissions.create','submissions.review'))
  or (r.key = 'author' and p.code in ('content.create','submissions.create'))
  or (r.key = 'user' and p.code = 'submissions.create');

insert into public.sections (slug, title, position)
select s, t, n from unnest(
  array['history','countries','characters','military','technologies','diplomacy','economy','documents','news','maps'],
  array['Історія','Держави','Персонажі','Військова справа','Технології','Міжнародні відносини','Економіка','Документи','Новини','Карта світу']
) with ordinality as x(s, t, n);

-- Політики
alter table public.profiles enable row level security;
alter table public.roles enable row level security;
alter table public.permissions enable row level security;
alter table public.role_permissions enable row level security;
alter table public.sections enable row level security;
alter table public.section_access enable row level security;
alter table public.user_roles enable row level security;
alter table public.audit_logs enable row level security;

create policy read on public.profiles for select to authenticated
  using (id = auth.uid() or private.is_active());
create policy own_update on public.profiles for update to authenticated
  using (id = auth.uid() and private.is_active()) with check (id = auth.uid());
create policy read on public.roles for select to authenticated using (private.is_active());
create policy manage on public.roles for all to authenticated
  using (private.has_permission('roles.manage')) with check (private.has_permission('roles.manage'));
create policy read on public.permissions for select to authenticated using (private.is_active());
create policy read on public.role_permissions for select to authenticated using (private.is_active());
create policy manage on public.role_permissions for all to authenticated
  using (private.has_permission('roles.manage')) with check (private.has_permission('roles.manage'));
create policy read on public.user_roles for select to authenticated
  using (user_id = auth.uid() or private.has_permission('users.manage') or private.has_permission('roles.manage'));
create policy manage on public.user_roles for all to authenticated
  using (private.has_permission('roles.manage')) with check (private.has_permission('roles.manage'));
create policy read on public.sections for select to authenticated using (private.can_view_section(id));
create policy manage on public.sections for all to authenticated
  using (private.has_permission('sections.manage')) with check (private.has_permission('sections.manage'));
create policy manage on public.section_access for all to authenticated
  using (private.has_permission('sections.manage')) with check (private.has_permission('sections.manage'));
create policy read on public.audit_logs for select to authenticated
  using (private.has_permission('audit.read'));

create trigger audit after insert or update or delete on public.roles for each row execute function private.audit();
create trigger audit after insert or update or delete on public.role_permissions for each row execute function private.audit();
create trigger audit after insert or update or delete on public.user_roles for each row execute function private.audit();
create trigger audit after insert or update or delete on public.sections for each row execute function private.audit();
create trigger audit after insert or update or delete on public.section_access for each row execute function private.audit();
create trigger audit after update on public.profiles for each row
  when (old.status is distinct from new.status) execute function private.audit();

-- Явні права для Data API
revoke all on public.profiles, public.roles, public.permissions, public.role_permissions, public.sections,
  public.section_access, public.user_roles, public.audit_logs from anon, authenticated;
grant select on public.profiles, public.roles, public.permissions, public.role_permissions, public.sections,
  public.section_access, public.user_roles, public.audit_logs to authenticated;
grant update (username, display_name, bio, avatar_path) on public.profiles to authenticated;
grant insert (key, name), update (name), delete on public.roles to authenticated;
grant insert, delete on public.role_permissions, public.section_access, public.user_roles to authenticated;
grant insert, update, delete on public.sections to authenticated;
grant all on public.profiles, public.roles, public.permissions, public.role_permissions, public.sections,
  public.section_access, public.user_roles, public.audit_logs to service_role;
grant usage on schema private to authenticated;
revoke all on all functions in schema private from public;
grant execute on all functions in schema private to authenticated;
revoke all on function public.set_user_status(uuid, public.user_status) from public, anon;
grant execute on function public.set_user_status(uuid, public.user_status) to authenticated;
