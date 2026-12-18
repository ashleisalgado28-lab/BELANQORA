create table public.qfe_compliance_documents (
 organization_id uuid not null references public.qfe_organizations(id) on delete restrict,
 document_code text not null check (document_code in ('MSA','SOW','NDA','DPA','PAYROLL','AI','SLA')),
 version text not null check (char_length(version) between 1 and 40),
 review_state text not null default 'draft' check (review_state in ('draft','legal_review_pending')),
 created_at timestamptz not null default now(),
 primary key(organization_id,document_code)
);
alter table public.qfe_compliance_documents enable row level security;
revoke all on public.qfe_compliance_documents from public,anon,authenticated;
grant select on public.qfe_compliance_documents to authenticated;
create policy qfe_compliance_read on public.qfe_compliance_documents for select to authenticated using (exists(select 1 from public.qfe_memberships m where m.organization_id=qfe_compliance_documents.organization_id and m.user_id=(select auth.uid()) and m.active and m.role in ('owner','manager')));
comment on table public.qfe_compliance_documents is 'Internal legal draft register. Not a signature, approval, executed contract or authorization to process payroll. No application write access.';

