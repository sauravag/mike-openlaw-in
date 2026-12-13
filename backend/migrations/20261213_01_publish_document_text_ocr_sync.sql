-- Migration date: 2026-12-13
-- Keep document_versions.textless_page_count in sync when OCR finishes in
-- publish_document_text, and re-queue previously indexed textless documents so
-- OCRia-nano extracts their text automatically.

create or replace function public.publish_document_text(
  p_version_id uuid,
  p_revision uuid,
  p_text text,
  p_sha256 text,
  p_textless_pages integer
)
returns boolean
language plpgsql
security invoker
set search_path = public, pg_temp
as $$
begin
  update public.document_versions
     set textless_page_count = coalesce(p_textless_pages, textless_page_count)
   where id = p_version_id
     and text_revision = p_revision
     and deleted_at is null;
  if not found then return false; end if;

  update public.document_version_texts
     set status = 'ready',
         text_content = p_text,
         source_sha256 = p_sha256,
         textless_page_count = p_textless_pages,
         error_code = null,
         updated_at = now()
   where version_id = p_version_id
     and source_revision = p_revision
     and extractor_version = 1;
  return found;
end;
$$;

revoke all on function public.publish_document_text(uuid, uuid, text, text, integer)
  from public, anon, authenticated;
grant execute on function public.publish_document_text(uuid, uuid, text, text, integer)
  to service_role;

update public.document_version_texts t
   set status = 'pending',
       text_content = null,
       source_sha256 = null,
       textless_page_count = null,
       error_code = null,
       updated_at = now()
  from public.document_versions v
  join public.documents d on d.id = v.document_id
 where t.version_id = v.id
   and t.source_revision = v.text_revision
   and t.extractor_version = 1
   and t.status = 'ready'
   and coalesce(t.textless_page_count, 0) > 0
   and v.deleted_at is null
   and v.storage_path is not null
   and d.archived_at is null;

select public.backfill_document_text(100, false);
