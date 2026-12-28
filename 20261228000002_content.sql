-- Valor Honor: статті, версії, пропозиції, модерація, налаштування
create type public.content_status as enum ('draft','published','archived');
create type public.submission_status as enum
  ('draft','submitted','under_review','revision_requested','approved','published','rejected');

create function private.join_text(text[]) returns text
language sql immutable set search_path = '' as $$ select array_to_string($1, ' ') $$;

create table public.content_types (
  id uuid primary key default gen_random_uuid(),
  key text not null unique, name text not null,
  fields jsonb not null default '[]' check (jsonb_typeof(fields) = 'array'),
  created_at timestamptz not null default now()
);
create table public.scenarios (
  id uuid primary key default gen_random_uuid(),
  title text not null, description text, base_label text,
  author_id uuid default auth.uid() references public.profiles on delete set null,
  created_at timestamptz not null default now()
);
create table public.articles (
  id uuid primary key default gen_random_uuid(),
  section_id uuid not null references public.sections,
  type_id uuid references public.content_types,
  scenario_id uuid references public.scenarios on delete cascade,   -- null = офіційний канон
  base_article_id uuid references public.articles on delete set null,
  slug text not null check (slug ~ '^[a-z0-9-]+$'),
  title text not null check (title <> ''),
  alt_names text[] not null default '{}',
  summary text,
  body jsonb not null default '{}',        -- документ Tiptap
  attributes jsonb not null default '{}',  -- власні поля типу
  status public.content_status not null default 'draft',
  publish_at timestamptz,                  -- відкладена публікація
  published_at timestamptz,
  version int not null default 0,
  change_reason text, editor_comment text,
  author_id uuid default auth.uid() references public.profiles on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  search tsvector generated always as (
    setweight(to_tsvector('simple'::regconfig, title || ' ' || private.join_text(alt_names)), 'A') ||
    setweight(to_tsvector('simple'::regconfig, coalesce(summary, '')), 'B') ||
    setweight(jsonb_to_tsvector('simple'::regconfig, body, '["string"]'), 'C')) stored,
  unique nulls not distinct (scenario_id, slug)
);
create index on public.articles using gin (search);
create index on public.articles using gin (title extensions.gin_trgm_ops);
create index on public.articles (section_id, status);

create table public.article_versions (
  article_id uuid not null references public.articles on delete cascade,
  version int not null,
  title text not null, summary text, body jsonb not null, attributes jsonb not null,
  changed_by uuid, approved_by uuid,
  change_reason text, editor_comment text,
  created_at timestamptz not null default now(),
  primary key (article_id, version)
);

create function private.article_before() returns trigger
language plpgsql set search_path = '' as $$
declare changed boolean;
begin
  if tg_op = 'UPDATE' then
    new.author_id := case when auth.uid() is null then new.author_id else old.author_id end;
    new.scenario_id := old.scenario_id;
    new.created_at := old.created_at;
    new.version := old.version;
    if new.change_reason is not distinct from old.change_reason then new.change_reason := null; end if;
    if new.editor_comment is not distinct from old.editor_comment then new.editor_comment := null; end if;
    changed := old.status <> 'published' or
      (new.title, new.summary, new.body, new.attributes) is distinct from (old.title, old.summary, old.body, old.attributes);
  else
    new.version := 0; changed := true;
  end if;
  new.updated_at := now();
  if new.status = 'published' and changed then
    new.version := new.version + 1;
    new.published_at := coalesce(new.published_at, now());
  end if;
  return new;
end $$;
create trigger before_write before insert or update on public.articles
  for each row execute function private.article_before();

create function private.article_snapshot() returns trigger
language plpgsql security definer set search_path = '' as $$
declare v_author uuid := nullif(current_setting('vh.change_author', true), '')::uuid;
begin
  if new.status = 'published' and new.version > 0
     and not exists (select 1 from public.article_versions where article_id = new.id and version = new.version) then
    insert into public.article_versions
      (article_id, version, title, summary, body, attributes, changed_by, approved_by, change_reason, editor_comment)
    values (new.id, new.version, new.title, new.summary, new.body, new.attributes,
            coalesce(v_author, auth.uid()), case when v_author is not null then auth.uid() end,
            new.change_reason, new.editor_comment);
  end if;
  return null;
end $$;
create trigger snapshot after insert or update on public.articles
  for each row execute function private.article_snapshot();
create trigger audit after delete on public.articles for each row execute function private.audit();

create function private.can_write_article(p_id uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.articles a where a.id = p_id
    and private.can_view_section(a.section_id)
    and (private.has_permission('content.publish', a.section_id)
      or (a.status = 'draft' and (private.has_permission('content.edit', a.section_id)
        or (a.author_id = auth.uid() and private.has_permission('content.create', a.section_id))))))
$$;

create table public.submissions (
  id uuid primary key default gen_random_uuid(),
  kind text not null default 'article' check (kind in ('article','section')),
  article_id uuid references public.articles on delete cascade,  -- null = новий матеріал
  section_id uuid references public.sections,
  title text not null check (title <> ''),
  slug text check (slug ~ '^[a-z0-9-]+$'),
  summary text,
  body jsonb not null default '{}',
  attributes jsonb not null default '{}',
  reason text,
  status public.submission_status not null default 'draft',
  author_id uuid not null default auth.uid() references public.profiles on delete cascade,
  assigned_to uuid references public.profiles on delete set null,
  base_version int,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (kind = 'section' or section_id is not null)
);
create index on public.submissions (status, section_id);

create function private.submission_before() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.article_id is not null then
    -- розділ завжди береться зі статті, щоб не обійти права іншого розділу
    select section_id into new.section_id from public.articles where id = new.article_id;
    if tg_op = 'INSERT' then
      select version into new.base_version from public.articles where id = new.article_id;
    elsif old.status = 'revision_requested' and new.status = 'submitted' then
      select version into new.base_version from public.articles where id = new.article_id;
    end if;
  end if;
  new.updated_at := now();
  return new;
end $$;
create trigger before_write before insert or update on public.submissions
  for each row execute function private.submission_before();

create table public.submission_comments (
  id uuid primary key default gen_random_uuid(),
  submission_id uuid not null references public.submissions on delete cascade,
  author_id uuid not null default auth.uid() references public.profiles on delete cascade,
  body text not null check (char_length(body) between 1 and 5000),
  created_at timestamptz not null default now()
);
create table public.moderation_history (
  id bigint generated always as identity primary key,
  submission_id uuid not null references public.submissions on delete cascade,
  actor_id uuid, from_status public.submission_status, to_status public.submission_status not null,
  comment text, created_at timestamptz not null default now()
);
create table public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles on delete cascade,
  message text not null, link text, read_at timestamptz,
  created_at timestamptz not null default now()
);
create table public.favorites (
  user_id uuid not null default auth.uid() references public.profiles on delete cascade,
  article_id uuid not null references public.articles on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, article_id)
);
create table public.user_activity (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references public.profiles on delete cascade,
  action text not null check (char_length(action) <= 200),
  article_id uuid references public.articles on delete set null,
  created_at timestamptz not null default now()
);
create table public.tags (id uuid primary key default gen_random_uuid(), name text not null unique);
create table public.article_tags (
  article_id uuid not null references public.articles on delete cascade,
  tag_id uuid not null references public.tags on delete cascade,
  primary key (article_id, tag_id)
);
create table public.article_relations (
  article_id uuid not null references public.articles on delete cascade,
  target_id uuid not null references public.articles on delete cascade,
  kind text not null default 'related',
  primary key (article_id, target_id, kind)
);
create table public.media_files (
  id uuid primary key default gen_random_uuid(),
  article_id uuid references public.articles on delete set null,
  path text not null unique, mime_type text not null, size_bytes bigint not null check (size_bytes >= 0),
  uploaded_by uuid not null default auth.uid() references public.profiles on delete cascade,
  created_at timestamptz not null default now()
);
create table public.navigation_items (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid references public.navigation_items on delete cascade,
  section_id uuid references public.sections on delete cascade,
  label text not null, icon text,
  external_url text check (external_url ~ '^https://'),
  position int not null default 0, is_hidden boolean not null default false
);
create table public.site_settings (key text primary key, value jsonb not null, updated_at timestamptz not null default now());
create table public.page_layouts (id uuid primary key default gen_random_uuid(), name text not null unique, layout jsonb not null default '{}');
insert into public.site_settings (key, value) values ('auto_publish', 'false'), ('platform_name', '"Valor Honor"');

-- Модерація
create function private.apply_submission(s public.submissions, p_comment text) returns void
language plpgsql security definer set search_path = '' as $$
declare a public.articles; v_id uuid;
begin
  perform set_config('vh.change_author', s.author_id::text, true);
  if s.article_id is null then
    insert into public.articles (section_id, slug, title, summary, body, attributes, status, author_id, change_reason, editor_comment)
    values (s.section_id, coalesce(s.slug, 'm-' || replace(s.id::text, '-', '')), s.title, s.summary,
            s.body, s.attributes, 'published', s.author_id, s.reason, p_comment)
    returning id into v_id;
    update public.submissions set article_id = v_id where id = s.id;
  else
    select * into a from public.articles where id = s.article_id for update;
    if a.status <> 'published' or a.version is distinct from s.base_version then
      raise exception 'Стаття змінилася після подання пропозиції: поверніть її на доопрацювання';
    end if;
    update public.articles set title = s.title, summary = s.summary, body = s.body, attributes = s.attributes,
      change_reason = s.reason, editor_comment = p_comment where id = a.id;
  end if;
  perform set_config('vh.change_author', '', true);
end $$;

create function public.review_submission(p_id uuid, p_decision public.submission_status, p_comment text default null)
returns public.submission_status
language plpgsql security definer set search_path = '' as $$
declare s public.submissions; v_to public.submission_status := p_decision; v_publisher boolean;
begin
  select * into s from public.submissions where id = p_id for update;
  if not found then raise exception 'Пропозицію не знайдено'; end if;
  v_publisher := private.has_permission('content.publish', s.section_id);
  if not (case when p_decision = 'published' then v_publisher
               else private.has_permission('submissions.review', s.section_id) end)
     or (s.section_id is not null and not private.can_view_section(s.section_id)) then
    raise exception 'Недостатньо прав';
  end if;
  if s.author_id = auth.uid() and not v_publisher then raise exception 'Не можна модерувати власну пропозицію'; end if;
  if not coalesce(case p_decision
      when 'under_review' then s.status = 'submitted'
      when 'approved' then s.status in ('submitted','under_review')
      when 'revision_requested' then s.status in ('submitted','under_review','approved')
      when 'rejected' then s.status in ('submitted','under_review','approved')
      when 'published' then s.status = 'approved'
    end, false) then
    raise exception 'Перехід % → % заборонено', s.status, p_decision;
  end if;
  if s.kind = 'article' and (p_decision = 'published' or (p_decision = 'approved' and
       (select value = 'true'::jsonb from public.site_settings where key = 'auto_publish'))) then
    perform private.apply_submission(s, p_comment);
    v_to := 'published';
  end if;
  update public.submissions set status = v_to where id = p_id;
  insert into public.moderation_history (submission_id, actor_id, from_status, to_status, comment)
    values (p_id, auth.uid(), s.status, v_to, p_comment);
  insert into public.notifications (user_id, message, link)
    values (s.author_id, format('Пропозиція «%s»: %s', s.title, v_to), '/proposals/' || p_id);
  return v_to;
end $$;

create function public.assign_submission(p_id uuid, p_user uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare s public.submissions;
begin
  select * into s from public.submissions where id = p_id and status <> 'draft';
  if not found or not private.has_permission('submissions.review', s.section_id) then raise exception 'Недостатньо прав'; end if;
  if not exists (select 1 from public.user_roles ur join public.role_permissions rp using (role_id)
                 join public.permissions p on p.id = rp.permission_id
                 where ur.user_id = p_user and p.code in ('submissions.review','content.edit')) then
    raise exception 'Відповідальним може бути лише редактор або модератор';
  end if;
  update public.submissions set assigned_to = p_user where id = p_id;
end $$;

create function public.restore_version(p_article uuid, p_version int) returns void
language plpgsql security definer set search_path = '' as $$
declare a public.articles; v public.article_versions;
begin
  select * into a from public.articles where id = p_article for update;
  if not found or not private.has_permission('content.publish', a.section_id)
     or not private.can_view_section(a.section_id) then raise exception 'Недостатньо прав'; end if;
  select * into v from public.article_versions where article_id = p_article and version = p_version;
  if not found then raise exception 'Версію не знайдено'; end if;
  update public.articles set title = v.title, summary = v.summary, body = v.body, attributes = v.attributes,
    change_reason = 'Відновлено версію ' || p_version where id = p_article;
end $$;

-- Політики
do $$ declare t text; begin
  foreach t in array array['content_types','scenarios','articles','article_versions','submissions','submission_comments',
    'moderation_history','notifications','favorites','user_activity','tags','article_tags','article_relations',
    'media_files','navigation_items','site_settings','page_layouts']
  loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select on public.%I to authenticated', t);
    execute format('grant all on public.%I to service_role', t);
  end loop;
end $$;

create policy read on public.articles for select to authenticated using (
  private.can_view_section(section_id) and (
    (status = 'published' and (publish_at is null or publish_at <= now()))
    or author_id = auth.uid()
    or private.has_permission('content.edit', section_id)
    or private.has_permission('content.publish', section_id)));
create policy ins on public.articles for insert to authenticated with check (
  private.can_view_section(section_id) and author_id = auth.uid() and (
    private.has_permission('content.publish', section_id)
    or (status = 'draft' and private.has_permission('content.create', section_id))));
create policy upd on public.articles for update to authenticated
  using (private.can_view_section(section_id) and (private.has_permission('content.publish', section_id)
    or (status = 'draft' and (private.has_permission('content.edit', section_id)
      or (author_id = auth.uid() and private.has_permission('content.create', section_id))))))
  with check (private.can_view_section(section_id) and (private.has_permission('content.publish', section_id)
    or (status = 'draft' and (private.has_permission('content.edit', section_id)
      or (author_id = auth.uid() and private.has_permission('content.create', section_id))))));
create policy del on public.articles for delete to authenticated
  using (private.can_view_section(section_id) and private.has_permission('content.delete', section_id));
grant insert (section_id, type_id, scenario_id, base_article_id, slug, title, alt_names, summary, body, attributes,
              status, publish_at, change_reason, editor_comment),
      update (section_id, type_id, slug, title, alt_names, summary, body, attributes,
              status, publish_at, change_reason, editor_comment),
      delete on public.articles to authenticated;

create policy read on public.article_versions for select to authenticated
  using (exists (select 1 from public.articles a where a.id = article_id));

create policy read on public.submissions for select to authenticated using (
  private.is_active() and (author_id = auth.uid()
    or (status <> 'draft' and (assigned_to = auth.uid() or private.has_permission('submissions.review', section_id)))));
create policy ins on public.submissions for insert to authenticated with check (
  author_id = auth.uid() and status in ('draft','submitted')
  and private.has_permission('submissions.create', section_id)
  and (section_id is null or private.can_view_section(section_id))
  and (article_id is null or exists (select 1 from public.articles a where a.id = article_id)));
create policy upd on public.submissions for update to authenticated
  using (author_id = auth.uid() and private.is_active() and status in ('draft','revision_requested'))
  with check (author_id = auth.uid() and status in ('draft','submitted','revision_requested')
    and private.has_permission('submissions.create', section_id)
    and (section_id is null or private.can_view_section(section_id)));
create policy del on public.submissions for delete to authenticated
  using (author_id = auth.uid() and private.is_active() and status = 'draft');
grant insert (kind, article_id, section_id, title, slug, summary, body, attributes, reason, status),
      update (section_id, title, slug, summary, body, attributes, reason, status),
      delete on public.submissions to authenticated;

create policy read on public.submission_comments for select to authenticated
  using (exists (select 1 from public.submissions s where s.id = submission_id));
create policy ins on public.submission_comments for insert to authenticated with check (
  author_id = auth.uid() and private.is_active()
  and exists (select 1 from public.submissions s where s.id = submission_id));
grant insert (submission_id, body) on public.submission_comments to authenticated;
create policy read on public.moderation_history for select to authenticated
  using (exists (select 1 from public.submissions s where s.id = submission_id));

create policy own on public.notifications for select to authenticated using (user_id = auth.uid() and private.is_active());
create policy own_upd on public.notifications for update to authenticated using (user_id = auth.uid() and private.is_active());
create policy own_del on public.notifications for delete to authenticated using (user_id = auth.uid() and private.is_active());
grant update (read_at), delete on public.notifications to authenticated;

create policy own on public.favorites for all to authenticated
  using (user_id = auth.uid() and private.is_active())
  with check (user_id = auth.uid() and private.is_active()
    and exists (select 1 from public.articles a where a.id = article_id));
grant insert (article_id), delete on public.favorites to authenticated;

create policy read on public.user_activity for select to authenticated
  using ((user_id = auth.uid() and private.is_active()) or private.has_permission('users.manage'));
create policy ins on public.user_activity for insert to authenticated
  with check (user_id = auth.uid() and private.is_active());
grant insert (action, article_id) on public.user_activity to authenticated;

create policy read on public.article_tags for select to authenticated
  using (exists (select 1 from public.articles a where a.id = article_id));
create policy write on public.article_tags for all to authenticated
  using (private.can_write_article(article_id)) with check (private.can_write_article(article_id));
create policy read on public.article_relations for select to authenticated using (
  exists (select 1 from public.articles a where a.id = article_id)
  and exists (select 1 from public.articles a where a.id = target_id));
create policy write on public.article_relations for all to authenticated
  using (private.can_write_article(article_id))
  with check (private.can_write_article(article_id) and exists (select 1 from public.articles a where a.id = target_id));
grant insert, delete on public.article_tags, public.article_relations to authenticated;

create policy read on public.media_files for select to authenticated using (
  private.is_active() and (uploaded_by = auth.uid()
    or exists (select 1 from public.articles a where a.id = article_id)));
create policy ins on public.media_files for insert to authenticated with check (
  private.is_active() and uploaded_by = auth.uid() and split_part(path, '/', 1) = auth.uid()::text
  and (article_id is null or private.can_write_article(article_id)));
create policy del on public.media_files for delete to authenticated using (
  private.is_active() and (uploaded_by = auth.uid() and (article_id is null or private.can_write_article(article_id))
    or private.has_permission('content.delete')));
grant insert (article_id, path, mime_type, size_bytes), delete on public.media_files to authenticated;

create policy read on public.navigation_items for select to authenticated using (
  private.is_active() and (private.has_permission('sections.manage')
    or (not is_hidden and (section_id is null or private.can_view_section(section_id)))));

do $$ declare r record; begin
  for r in select * from (values
    ('content_types','sections.manage'), ('navigation_items','sections.manage'), ('page_layouts','settings.manage'),
    ('site_settings','settings.manage'), ('tags','content.publish'), ('scenarios','content.publish')) v(t, p)
  loop
    if r.t <> 'navigation_items' then
      execute format('create policy read on public.%I for select to authenticated using (private.is_active())', r.t);
    end if;
    execute format('create policy manage on public.%I for all to authenticated using (private.has_permission(%L)) with check (private.has_permission(%L))', r.t, r.p, r.p);
    execute format('grant insert, update, delete on public.%I to authenticated', r.t);
    execute format('create trigger audit after insert or update or delete on public.%I for each row execute function private.audit()', r.t);
  end loop;
end $$;

revoke all on all functions in schema private from public;
grant execute on all functions in schema private to authenticated, service_role;
grant usage on schema private to service_role;
revoke all on function public.review_submission(uuid, public.submission_status, text),
  public.assign_submission(uuid, uuid), public.restore_version(uuid, int) from public, anon;
grant execute on function public.review_submission(uuid, public.submission_status, text),
  public.assign_submission(uuid, uuid), public.restore_version(uuid, int) to authenticated;
