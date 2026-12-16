-- HyperCamp · IFBA Irecê — esquema do banco (Supabase / PostgreSQL)
-- Rode este arquivo inteiro no SQL Editor do Supabase.
--
-- Princípios de segurança:
--  * RLS (Row Level Security) ligado em TODAS as tabelas: sem política, ninguém lê nem escreve.
--  * Só e-mails @ifba.edu.br conseguem criar conta (gatilho em auth.users).
--  * Pontos, compras e respostas de desafios só mudam por funções no servidor
--    (security definer). O aluno não consegue dar pontos a si mesmo pelo navegador.
--  * O gabarito dos desafios fica numa tabela que o aluno não consegue ler.

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------- tipos
do $$ begin
  create type papel as enum ('aluno', 'monitor', 'professor', 'admin');
exception when duplicate_object then null; end $$;

do $$ begin
  create type tipo_sala as enum ('campus', 'semestre', 'grupo');
exception when duplicate_object then null; end $$;

-- ---------------------------------------------------------------- perfis
create table if not exists public.perfis (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null unique check (email ~* '@([a-z0-9-]+\.)*ifba\.edu\.br$'),
  nome text not null check (char_length(nome) between 2 and 60),
  curso text not null default '' check (char_length(curso) <= 40),
  semestre smallint not null default 1 check (semestre between 1 and 10),
  papel papel not null default 'aluno',
  pontos integer not null default 0 check (pontos >= 0),
  avatar jsonb,
  -- aparência do app: { tema, fundo, botoes, icones, fonte, efeito }
  visual jsonb not null default '{}',
  categorias_silenciadas text[] not null default '{}',
  ultimo_checkin date,
  criado_em timestamptz not null default now()
);

create or replace function public.eh_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from perfis where id = auth.uid() and papel = 'admin');
$$;

create or replace function public.eh_equipe() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from perfis where id = auth.uid() and papel in ('monitor', 'professor', 'admin'));
$$;

-- Bloqueia cadastro fora do domínio (antes de gravar o usuário).
create or replace function public.validar_email_usuario() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.email is null or new.email !~* '@([a-z0-9-]+\.)*ifba\.edu\.br$' then
    raise exception 'Somente e-mails institucionais @ifba.edu.br podem entrar.';
  end if;
  return new;
end $$;

-- Cria o perfil depois que o usuário existe em auth.users (o perfil aponta para ele).
create or replace function public.ao_criar_usuario() returns trigger
language plpgsql security definer set search_path = public as $$
declare v_nome text;
begin
  v_nome := left(trim(coalesce(nullif(new.raw_user_meta_data ->> 'full_name', ''), split_part(new.email, '@', 1))), 60);
  if char_length(v_nome) < 2 then v_nome := split_part(new.email, '@', 1); end if;
  insert into perfis (id, email, nome)
  values (new.id, lower(new.email), v_nome)
  on conflict (id) do nothing;
  return new;
end $$;

drop trigger if exists ao_criar_usuario on auth.users;
drop trigger if exists validar_email_usuario on auth.users;
create trigger validar_email_usuario
  before insert or update of email on auth.users
  for each row execute function public.validar_email_usuario();
create trigger ao_criar_usuario
  after insert on auth.users
  for each row execute function public.ao_criar_usuario();

-- O aluno só pode editar estes campos do próprio perfil (nunca pontos ou papel).
alter table perfis enable row level security;
revoke update on perfis from authenticated;
grant update (nome, curso, semestre, avatar, visual, categorias_silenciadas) on perfis to authenticated;

drop policy if exists perfis_ler on perfis;
create policy perfis_ler on perfis for select to authenticated using (true);
drop policy if exists perfis_editar_proprio on perfis;
create policy perfis_editar_proprio on perfis for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

-- ---------------------------------------------------------------- pontos
create table if not exists public.transacoes_pontos (
  id bigserial primary key,
  usuario_id uuid not null references perfis (id) on delete cascade,
  valor integer not null,
  motivo text not null,
  referencia text,
  criado_em timestamptz not null default now()
);
create index if not exists transacoes_usuario on transacoes_pontos (usuario_id, criado_em desc);
alter table transacoes_pontos enable row level security;
drop policy if exists transacoes_ler_proprias on transacoes_pontos;
create policy transacoes_ler_proprias on transacoes_pontos for select to authenticated using (usuario_id = auth.uid());
-- Sem política de insert: só funções security definer gravam aqui.

create or replace function public._mover_pontos(p_usuario uuid, p_valor integer, p_motivo text, p_ref text)
returns void language plpgsql security definer set search_path = public as $$
begin
  update perfis set pontos = pontos + p_valor where id = p_usuario;
  insert into transacoes_pontos (usuario_id, valor, motivo, referencia) values (p_usuario, p_valor, p_motivo, p_ref);
end $$;
revoke all on function public._mover_pontos from public, anon, authenticated;

create or replace function public.checkin_diario() returns integer
language plpgsql security definer set search_path = public as $$
declare v_hoje date := (now() at time zone 'America/Bahia')::date;
begin
  update perfis set ultimo_checkin = v_hoje
   where id = auth.uid() and (ultimo_checkin is null or ultimo_checkin < v_hoje);
  if not found then return 0; end if;
  perform _mover_pontos(auth.uid(), 5, 'Entrada diária', v_hoje::text);
  return 5;
end $$;

-- ---------------------------------------------------------------- notícias
create table if not exists public.noticias (
  id uuid primary key default gen_random_uuid(),
  titulo text not null check (char_length(titulo) between 5 and 120),
  resumo text not null default '' check (char_length(resumo) <= 200),
  conteudo text not null default '' check (char_length(conteudo) <= 4000),
  link text check (link is null or link ~ '^https://'),
  autor_id uuid references perfis (id) on delete set null,
  criada_em timestamptz not null default now()
);
alter table noticias enable row level security;
drop policy if exists noticias_ler on noticias;
create policy noticias_ler on noticias for select to authenticated using (true);
drop policy if exists noticias_admin on noticias;
create policy noticias_admin on noticias for all to authenticated using (eh_admin()) with check (eh_admin());

-- ---------------------------------------------------------------- disciplinas e Jogos.Esi
create table if not exists public.disciplinas (
  id uuid primary key default gen_random_uuid(),
  nome text not null,
  curso text not null,
  semestre smallint not null check (semestre between 1 and 10)
);
alter table disciplinas enable row level security;
drop policy if exists disciplinas_ler on disciplinas;
create policy disciplinas_ler on disciplinas for select to authenticated using (true);
drop policy if exists disciplinas_admin on disciplinas;
create policy disciplinas_admin on disciplinas for all to authenticated using (eh_admin()) with check (eh_admin());

create table if not exists public.quizzes (
  id uuid primary key default gen_random_uuid(),
  disciplina_id uuid not null references disciplinas (id) on delete cascade,
  titulo text not null check (char_length(titulo) between 3 and 80),
  descricao text not null default '' check (char_length(descricao) <= 200),
  recompensa integer not null default 20 check (recompensa between 5 and 100),
  autor_id uuid references perfis (id) on delete set null,
  publicado boolean not null default true,
  criado_em timestamptz not null default now()
);

create table if not exists public.questoes (
  id uuid primary key default gen_random_uuid(),
  quiz_id uuid not null references quizzes (id) on delete cascade,
  ordem smallint not null,
  enunciado text not null check (char_length(enunciado) between 5 and 300),
  alternativas text[] not null check (array_length(alternativas, 1) between 2 and 5)
);

-- Gabarito separado: só a equipe lê.
create table if not exists public.gabaritos (
  questao_id uuid primary key references questoes (id) on delete cascade,
  correta smallint not null check (correta between 0 and 4)
);

create table if not exists public.tentativas (
  id bigserial primary key,
  quiz_id uuid not null references quizzes (id) on delete cascade,
  usuario_id uuid not null references perfis (id) on delete cascade,
  acertos integer not null,
  total integer not null,
  pontos integer not null default 0,
  criado_em timestamptz not null default now()
);
create index if not exists tentativas_usuario on tentativas (usuario_id, quiz_id);

alter table quizzes enable row level security;
alter table questoes enable row level security;
alter table gabaritos enable row level security;
alter table tentativas enable row level security;

drop policy if exists quizzes_ler on quizzes;
create policy quizzes_ler on quizzes for select to authenticated using (publicado or eh_equipe());
drop policy if exists quizzes_equipe on quizzes;
create policy quizzes_equipe on quizzes for all to authenticated
  using (eh_admin() or (eh_equipe() and autor_id = auth.uid()))
  with check (eh_equipe() and (autor_id = auth.uid() or eh_admin()));

drop policy if exists questoes_ler on questoes;
create policy questoes_ler on questoes for select to authenticated
  using (exists (select 1 from quizzes q where q.id = quiz_id and (q.publicado or eh_equipe())));
drop policy if exists questoes_equipe on questoes;
create policy questoes_equipe on questoes for all to authenticated
  using (exists (select 1 from quizzes q where q.id = quiz_id and (eh_admin() or q.autor_id = auth.uid())))
  with check (exists (select 1 from quizzes q where q.id = quiz_id and (eh_admin() or q.autor_id = auth.uid())));

drop policy if exists gabaritos_equipe on gabaritos;
create policy gabaritos_equipe on gabaritos for all to authenticated
  using (exists (select 1 from questoes x join quizzes q on q.id = x.quiz_id where x.id = questao_id and (eh_admin() or q.autor_id = auth.uid())))
  with check (exists (select 1 from questoes x join quizzes q on q.id = x.quiz_id where x.id = questao_id and (eh_admin() or q.autor_id = auth.uid())));

drop policy if exists tentativas_ler_proprias on tentativas;
create policy tentativas_ler_proprias on tentativas for select to authenticated using (usuario_id = auth.uid());

-- Corrige no servidor, grava a tentativa e dá pontos só na primeira vez que pontuar.
create or replace function public.responder_quiz(p_quiz uuid, p_respostas smallint[])
returns table (acertos integer, total integer, pontos integer, gabarito smallint[])
language plpgsql security definer set search_path = public as $$
declare
  v_quiz quizzes;
  v_gab smallint[];
  v_acertos integer := 0;
  v_total integer;
  v_pontos integer := 0;
begin
  if auth.uid() is null then raise exception 'Entre para responder.'; end if;
  select * into v_quiz from quizzes where id = p_quiz and publicado;
  if not found then raise exception 'Desafio não encontrado.'; end if;

  select array_agg(g.correta order by x.ordem) into v_gab
    from questoes x join gabaritos g on g.questao_id = x.id where x.quiz_id = p_quiz;
  v_total := coalesce(array_length(v_gab, 1), 0);
  if v_total = 0 then raise exception 'Desafio sem questões.'; end if;

  for i in 1..v_total loop
    if p_respostas[i] = v_gab[i] then v_acertos := v_acertos + 1; end if;
  end loop;

  if v_acertos > 0 and not exists (select 1 from tentativas t where t.quiz_id = p_quiz and t.usuario_id = auth.uid() and t.pontos > 0) then
    v_pontos := round(v_quiz.recompensa::numeric * v_acertos / v_total);
    perform _mover_pontos(auth.uid(), v_pontos, 'Jogos.Esi: ' || v_quiz.titulo, p_quiz::text);
  end if;

  insert into tentativas (quiz_id, usuario_id, acertos, total, pontos) values (p_quiz, auth.uid(), v_acertos, v_total, v_pontos);
  return query select v_acertos, v_total, v_pontos, v_gab;
end $$;

-- ---------------------------------------------------------------- avisos
create table if not exists public.avisos (
  id uuid primary key default gen_random_uuid(),
  destinatario_id uuid references perfis (id) on delete cascade, -- null = todos
  titulo text not null check (char_length(titulo) <= 120),
  conteudo text not null check (char_length(conteudo) <= 2000),
  categoria text not null default 'geral' check (categoria in ('academico', 'coordenacao', 'eventos', 'biblioteca', 'geral')),
  remetente text not null default 'Campus Irecê',
  criado_em timestamptz not null default now()
);
create table if not exists public.avisos_lidos (
  aviso_id uuid references avisos (id) on delete cascade,
  usuario_id uuid references perfis (id) on delete cascade,
  primary key (aviso_id, usuario_id)
);
alter table avisos enable row level security;
alter table avisos_lidos enable row level security;
drop policy if exists avisos_ler on avisos;
create policy avisos_ler on avisos for select to authenticated using (destinatario_id is null or destinatario_id = auth.uid());
drop policy if exists avisos_admin on avisos;
create policy avisos_admin on avisos for all to authenticated using (eh_admin()) with check (eh_admin());
drop policy if exists lidos_proprios on avisos_lidos;
create policy lidos_proprios on avisos_lidos for all to authenticated using (usuario_id = auth.uid()) with check (usuario_id = auth.uid());

-- ---------------------------------------------------------------- chat
create table if not exists public.salas (
  id uuid primary key default gen_random_uuid(),
  nome text not null check (char_length(nome) between 3 and 40),
  tipo tipo_sala not null,
  semestre smallint check (semestre between 1 and 10),
  criado_por uuid references perfis (id) on delete set null,
  criado_em timestamptz not null default now()
);
create table if not exists public.sala_membros (
  sala_id uuid references salas (id) on delete cascade,
  usuario_id uuid references perfis (id) on delete cascade,
  primary key (sala_id, usuario_id)
);
create table if not exists public.mensagens (
  id bigserial primary key,
  sala_id uuid not null references salas (id) on delete cascade,
  autor_id uuid not null references perfis (id) on delete cascade default auth.uid(),
  conteudo text not null check (char_length(btrim(conteudo)) between 1 and 500),
  criado_em timestamptz not null default now()
);
create index if not exists mensagens_sala on mensagens (sala_id, criado_em desc);

alter table salas enable row level security;
alter table sala_membros enable row level security;
alter table mensagens enable row level security;

create or replace function public.pode_ver_sala(p_sala uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from salas s
     where s.id = p_sala
       and (s.tipo <> 'grupo' or exists (select 1 from sala_membros m where m.sala_id = s.id and m.usuario_id = auth.uid()))
  );
$$;

drop policy if exists salas_ler on salas;
create policy salas_ler on salas for select to authenticated using (pode_ver_sala(id));
drop policy if exists salas_criar_grupo on salas;
create policy salas_criar_grupo on salas for insert to authenticated
  with check ((tipo = 'grupo' and criado_por = auth.uid()) or eh_admin());
drop policy if exists salas_admin on salas;
create policy salas_admin on salas for delete to authenticated using (eh_admin() or criado_por = auth.uid());

drop policy if exists membros_ler on sala_membros;
create policy membros_ler on sala_membros for select to authenticated using (pode_ver_sala(sala_id));
drop policy if exists membros_dono_adiciona on sala_membros;
create policy membros_dono_adiciona on sala_membros for insert to authenticated
  with check (exists (select 1 from salas s where s.id = sala_id and s.tipo = 'grupo' and s.criado_por = auth.uid()));
drop policy if exists membros_sair on sala_membros;
create policy membros_sair on sala_membros for delete to authenticated
  using (usuario_id = auth.uid() or exists (select 1 from salas s where s.id = sala_id and s.criado_por = auth.uid()));

drop policy if exists mensagens_ler on mensagens;
create policy mensagens_ler on mensagens for select to authenticated using (pode_ver_sala(sala_id));
drop policy if exists mensagens_enviar on mensagens;
create policy mensagens_enviar on mensagens for insert to authenticated
  with check (autor_id = auth.uid() and pode_ver_sala(sala_id));
drop policy if exists mensagens_apagar on mensagens;
create policy mensagens_apagar on mensagens for delete to authenticated using (autor_id = auth.uid() or eh_admin());

-- Quem cria um grupo vira membro automaticamente.
create or replace function public.ao_criar_sala() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.tipo = 'grupo' then
    insert into sala_membros (sala_id, usuario_id) values (new.id, new.criado_por) on conflict do nothing;
  end if;
  return new;
end $$;
drop trigger if exists ao_criar_sala on salas;
create trigger ao_criar_sala after insert on salas for each row execute function public.ao_criar_sala();

-- Anti-spam simples: no máximo 10 mensagens por minuto por pessoa.
create or replace function public.limite_mensagens() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from mensagens where autor_id = new.autor_id and criado_em > now() - interval '1 minute') >= 10 then
    raise exception 'Calma! Espere um pouco antes de enviar mais mensagens.';
  end if;
  return new;
end $$;
drop trigger if exists limite_mensagens on mensagens;
create trigger limite_mensagens before insert on mensagens for each row execute function public.limite_mensagens();

-- ---------------------------------------------------------------- Jogos.Alu
create table if not exists public.jogos_alu (
  id uuid primary key default gen_random_uuid(),
  autor_id uuid not null references perfis (id) on delete cascade default auth.uid(),
  titulo text not null check (char_length(titulo) between 3 and 60),
  descricao text not null default '' check (char_length(descricao) <= 300),
  repo_url text not null check (repo_url ~ '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$'),
  jogar_url text check (jogar_url is null or jogar_url ~ '^https://'),
  aprovado boolean not null default false,
  criado_em timestamptz not null default now()
);
create table if not exists public.feedbacks (
  id uuid primary key default gen_random_uuid(),
  jogo_id uuid not null references jogos_alu (id) on delete cascade,
  autor_id uuid not null references perfis (id) on delete cascade default auth.uid(),
  nota smallint not null check (nota between 1 and 5),
  comentario text not null check (char_length(comentario) between 5 and 400),
  criado_em timestamptz not null default now(),
  unique (jogo_id, autor_id)
);
alter table jogos_alu enable row level security;
alter table feedbacks enable row level security;

drop policy if exists jogos_ler on jogos_alu;
create policy jogos_ler on jogos_alu for select to authenticated using (aprovado or autor_id = auth.uid() or eh_admin());
drop policy if exists jogos_enviar on jogos_alu;
create policy jogos_enviar on jogos_alu for insert to authenticated with check (autor_id = auth.uid() and aprovado = false);
drop policy if exists jogos_admin on jogos_alu;
create policy jogos_admin on jogos_alu for update to authenticated using (eh_admin()) with check (eh_admin());
drop policy if exists jogos_apagar on jogos_alu;
create policy jogos_apagar on jogos_alu for delete to authenticated using (autor_id = auth.uid() or eh_admin());

drop policy if exists feedbacks_ler on feedbacks;
create policy feedbacks_ler on feedbacks for select to authenticated
  using (exists (select 1 from jogos_alu j where j.id = jogo_id and (j.aprovado or j.autor_id = auth.uid() or eh_admin())));
-- Feedback é gravado pela função abaixo (que também dá os pontos).

create or replace function public.enviar_feedback(p_jogo uuid, p_nota smallint, p_comentario text)
returns integer language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'Entre primeiro.'; end if;
  if not exists (select 1 from jogos_alu where id = p_jogo and aprovado and autor_id <> auth.uid()) then
    raise exception 'Jogo indisponível para feedback.';
  end if;
  insert into feedbacks (jogo_id, autor_id, nota, comentario) values (p_jogo, auth.uid(), p_nota, btrim(p_comentario));
  perform _mover_pontos(auth.uid(), 5, 'Feedback em Jogos.Alu', p_jogo::text);
  return 5;
exception when unique_violation then
  raise exception 'Você já avaliou este jogo.';
end $$;

-- ---------------------------------------------------------------- agenda
create table if not exists public.eventos (
  id uuid primary key default gen_random_uuid(),
  dono_id uuid references perfis (id) on delete cascade, -- null = evento do campus
  titulo text not null check (char_length(titulo) between 1 and 80),
  descricao text not null default '' check (char_length(descricao) <= 500),
  data date not null,
  hora time,
  local text check (local is null or char_length(local) <= 60),
  criado_em timestamptz not null default now()
);
alter table eventos enable row level security;
drop policy if exists eventos_ler on eventos;
create policy eventos_ler on eventos for select to authenticated using (dono_id is null or dono_id = auth.uid());
drop policy if exists eventos_pessoais on eventos;
create policy eventos_pessoais on eventos for all to authenticated using (dono_id = auth.uid()) with check (dono_id = auth.uid());
drop policy if exists eventos_campus_admin on eventos;
create policy eventos_campus_admin on eventos for all to authenticated using (dono_id is null and eh_admin()) with check (dono_id is null and eh_admin());

-- ---------------------------------------------------------------- loja
-- Só itens pagos ficam aqui; os grátis existem só no app (src/lib/catalogo.ts).
-- O id é "categoria:valor", o mesmo formato usado no avatar e no visual do perfil.
-- Os dados vêm de supabase/seed-loja.sql (gerado por scripts/gerar-seed-loja.mjs).
create table if not exists public.itens_loja (
  id text primary key check (id = categoria || ':' || valor),
  categoria text not null check (categoria in (
    'roupa', 'calca', 'calcado', 'cabeca', 'rosto', 'pescoco', 'costas', 'mao', 'mascote',
    'fundo', 'tema', 'botoes', 'icones', 'fonte', 'efeito')),
  valor text not null check (valor ~ '^[a-z0-9_]{1,24}$'),
  nome text not null,
  descricao text not null default '',
  preco integer not null check (preco > 0),
  promo smallint not null default 0 check (promo between 0 and 90),
  raridade text not null default 'comum' check (raridade in ('comum', 'raro', 'epico', 'lendario')),
  ativo boolean not null default true
);
create table if not exists public.pacotes (
  id text primary key check (id ~ '^pacote:[a-z0-9_]{1,24}$'),
  nome text not null,
  descricao text not null default '',
  desconto smallint not null check (desconto between 1 and 90),
  raridade text not null default 'raro' check (raridade in ('comum', 'raro', 'epico', 'lendario')),
  ativo boolean not null default true
);
create table if not exists public.pacote_itens (
  pacote_id text references pacotes (id) on delete cascade,
  item_id text references itens_loja (id) on delete cascade,
  primary key (pacote_id, item_id)
);
alter table pacotes enable row level security;
alter table pacote_itens enable row level security;
drop policy if exists pacotes_ler on pacotes;
create policy pacotes_ler on pacotes for select to authenticated using (ativo or eh_admin());
drop policy if exists pacotes_admin on pacotes;
create policy pacotes_admin on pacotes for all to authenticated using (eh_admin()) with check (eh_admin());
drop policy if exists pacote_itens_ler on pacote_itens;
create policy pacote_itens_ler on pacote_itens for select to authenticated using (true);
drop policy if exists pacote_itens_admin on pacote_itens;
create policy pacote_itens_admin on pacote_itens for all to authenticated using (eh_admin()) with check (eh_admin());

-- preço com promoção (mesma conta do app: precoFinal)
create or replace function public.preco_item(i itens_loja) returns integer
language sql immutable set search_path = public as $$
  select round(i.preco * (100 - i.promo) / 100.0)::integer;
$$;
create table if not exists public.inventario (
  usuario_id uuid references perfis (id) on delete cascade,
  item_id text references itens_loja (id),
  adquirido_em timestamptz not null default now(),
  primary key (usuario_id, item_id)
);
alter table itens_loja enable row level security;
alter table inventario enable row level security;
drop policy if exists itens_ler on itens_loja;
create policy itens_ler on itens_loja for select to authenticated using (ativo or eh_admin());
drop policy if exists itens_admin on itens_loja;
create policy itens_admin on itens_loja for all to authenticated using (eh_admin()) with check (eh_admin());
drop policy if exists inventario_ler on inventario;
create policy inventario_ler on inventario for select to authenticated using (usuario_id = auth.uid());

create or replace function public.comprar_item(p_item text) returns integer
language plpgsql security definer set search_path = public as $$
declare v_item itens_loja; v_saldo integer; v_preco integer;
begin
  if auth.uid() is null then raise exception 'Entre primeiro.'; end if;
  select * into v_item from itens_loja where id = p_item and ativo;
  if not found then raise exception 'Item não encontrado.'; end if;
  if exists (select 1 from inventario where usuario_id = auth.uid() and item_id = p_item) then
    raise exception 'Você já tem este item.';
  end if;
  v_preco := preco_item(v_item);
  select pontos into v_saldo from perfis where id = auth.uid() for update;
  if v_saldo < v_preco then raise exception 'Pontos insuficientes.'; end if;
  perform _mover_pontos(auth.uid(), -v_preco, 'Loja: ' || v_item.nome, p_item);
  insert into inventario (usuario_id, item_id) values (auth.uid(), p_item);
  return v_saldo - v_preco;
end $$;

-- Pacote: cobra só os itens que faltam, com o desconto do pacote.
create or replace function public.comprar_pacote(p_pacote text) returns integer
language plpgsql security definer set search_path = public as $$
declare v_pacote pacotes; v_soma integer; v_preco integer; v_saldo integer;
begin
  if auth.uid() is null then raise exception 'Entre primeiro.'; end if;
  select * into v_pacote from pacotes where id = p_pacote and ativo;
  if not found then raise exception 'Pacote não encontrado.'; end if;
  select pontos into v_saldo from perfis where id = auth.uid() for update;
  select coalesce(sum(preco_item(i)), 0) into v_soma
  from pacote_itens pi join itens_loja i on i.id = pi.item_id
  where pi.pacote_id = p_pacote and i.ativo
    and not exists (select 1 from inventario v where v.usuario_id = auth.uid() and v.item_id = i.id);
  if v_soma = 0 then raise exception 'Você já tem tudo deste pacote.'; end if;
  v_preco := round(v_soma * (100 - v_pacote.desconto) / 100.0)::integer;
  if v_saldo < v_preco then raise exception 'Pontos insuficientes.'; end if;
  perform _mover_pontos(auth.uid(), -v_preco, 'Loja: ' || v_pacote.nome, p_pacote);
  insert into inventario (usuario_id, item_id)
  select auth.uid(), pi.item_id from pacote_itens pi join itens_loja i on i.id = pi.item_id
  where pi.pacote_id = p_pacote and i.ativo
  on conflict do nothing;
  return v_saldo - v_preco;
end $$;

-- Avatar e visual só podem usar itens pagos que a pessoa possui.
-- Cada par chave/valor vira um id "chave:valor"; se esse id existe na loja, precisa estar no inventário.
create or replace function public.validar_perfil() returns trigger
language plpgsql security definer set search_path = public as $$
declare v_par record;
begin
  if new.avatar is not null and (jsonb_typeof(new.avatar) <> 'object' or pg_column_size(new.avatar) > 2000) then
    raise exception 'Avatar inválido.';
  end if;
  if jsonb_typeof(new.visual) <> 'object' or pg_column_size(new.visual) > 600 then
    raise exception 'Visual inválido.';
  end if;
  for v_par in
    select key, value from jsonb_each_text(coalesce(new.avatar, '{}'))
    union all
    select key, value from jsonb_each_text(new.visual)
  loop
    if v_par.value !~ '^[#a-z0-9_]{1,24}$' then
      raise exception 'Valor inválido em %.', v_par.key;
    end if;
    if exists (select 1 from itens_loja where id = v_par.key || ':' || v_par.value)
       and not exists (select 1 from inventario where usuario_id = new.id and item_id = v_par.key || ':' || v_par.value) then
      raise exception 'Item não comprado: %.', v_par.key || ':' || v_par.value;
    end if;
  end loop;
  return new;
end $$;
drop trigger if exists validar_perfil on perfis;
create trigger validar_perfil before update on perfis for each row execute function public.validar_perfil();

-- ---------------------------------------------------------------- permissões das funções
revoke execute on function public.checkin_diario, public.responder_quiz, public.enviar_feedback, public.comprar_item, public.comprar_pacote from public, anon;
grant execute on function public.checkin_diario, public.responder_quiz, public.enviar_feedback, public.comprar_item, public.comprar_pacote to authenticated;

-- Funções usadas pelas políticas: só para quem entrou (as políticas são todas "to authenticated").
revoke execute on function public.eh_admin, public.eh_equipe, public.pode_ver_sala from public, anon;
grant execute on function public.eh_admin, public.eh_equipe, public.pode_ver_sala to authenticated;

-- Funções de gatilho: rodam sozinhas no banco, ninguém precisa chamá-las pela API.
revoke execute on function public.validar_email_usuario, public.ao_criar_usuario, public.ao_criar_sala, public.limite_mensagens, public.validar_perfil
  from public, anon, authenticated;

-- ---------------------------------------------------------------- dados iniciais
-- Itens e pacotes da loja: rode também supabase/seed-loja.sql.

insert into salas (nome, tipo, semestre)
select v.nome, v.tipo::tipo_sala, v.semestre
from (values ('Campus Irecê', 'campus', null::smallint), ('1º semestre', 'semestre', 1), ('2º semestre', 'semestre', 2),
             ('3º semestre', 'semestre', 3), ('4º semestre', 'semestre', 4), ('5º semestre', 'semestre', 5), ('6º semestre', 'semestre', 6)) as v(nome, tipo, semestre)
where not exists (select 1 from salas s where s.nome = v.nome and s.tipo <> 'grupo');

-- Para tornar alguém admin (rode depois que a pessoa entrar uma vez):
--   update perfis set papel = 'admin' where email = 'seu.email@ifba.edu.br';
-- (esse update funciona no SQL Editor, que roda como dono do banco; pelo app é bloqueado.)

-- Realtime para o chat: mensagens novas chegam na hora (respeitando as políticas acima).
do $$ begin
  alter publication supabase_realtime add table public.mensagens;
exception when duplicate_object or undefined_object then null; end $$;
