-- Приватне сховище файлів. SVG та HTML навмисно не дозволені.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values
 ('media', 'media', false, 20971520, array['image/png','image/jpeg','image/webp','application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document','text/plain',
  'application/geo+json','audio/mpeg'])
on conflict (id) do nothing;

create function private.has_any_permission(p_code text) returns boolean
language sql stable security definer set search_path = '' as $$
  select private.is_active() and exists (select 1 from public.user_roles ur
    join public.role_permissions rp using (role_id) join public.permissions p on p.id = rp.permission_id
    where ur.user_id = auth.uid() and p.code = p_code)
$$;
revoke all on function private.has_any_permission(text) from public;
grant execute on function private.has_any_permission(text) to authenticated, service_role;

create policy vh_media_read on storage.objects for select to authenticated using (
  bucket_id = 'media' and private.is_active() and (split_part(name, '/', 1) = auth.uid()::text
    or exists (select 1 from public.media_files m where m.path = name)));
create policy vh_media_upload on storage.objects for insert to authenticated with check (
  bucket_id = 'media' and split_part(name, '/', 1) = auth.uid()::text
  and private.has_any_permission('content.create'));
create policy vh_media_delete on storage.objects for delete to authenticated using (
  bucket_id = 'media' and (split_part(name, '/', 1) = auth.uid()::text and private.is_active()
    or private.has_permission('content.delete')));
