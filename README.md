# HyperCamp IFBA: backend

Backend do **HyperCamp**, o app do Campus Irecê do IFBA (Programação Web, PRG04, 2026.2).

O backend roda no **Supabase** (PostgreSQL + Auth + Realtime). Toda a regra de negócio que precisa de
segurança fica no próprio banco: tabelas com RLS, gatilhos e funções `security definer` chamadas pelo app.

- Frontend: https://github.com/italo007-eng/HyperCamp_IFBA
- Aplicação: https://hyper-camp-ifba.vercel.app

## Arquivos

| Arquivo | O que faz |
|---|---|
| `schema.sql` | Cria tabelas, relacionamentos, políticas RLS, gatilhos e funções |
| `seed-loja.sql` | Itens e pacotes da loja (pode rodar de novo sem apagar compras) |
| `seed-disciplinas.sql` | Disciplinas usadas nos desafios (quizzes) |

## Tabelas

perfis, transacoes_pontos, noticias, disciplinas, quizzes, questoes, gabaritos, tentativas, avisos,
avisos_lidos, salas, sala_membros, mensagens, jogos_alu, feedbacks, eventos, itens_loja, pacotes,
pacote_itens, inventario.

São 20 tabelas ligadas por chaves estrangeiras. Alguns exemplos: perfil ↔ usuário do Auth,
quiz ↔ disciplina, questão ↔ quiz, tentativa ↔ quiz e perfil, mensagem ↔ sala e autor,
membro ↔ sala, feedback ↔ jogo, inventário ↔ item da loja.

## Funções (RPC)

- `checkin_diario`: pontos do check-in do dia
- `responder_quiz`: corrige no servidor e dá os pontos (o aluno não lê o gabarito)
- `enviar_feedback`: feedback em jogo de outro aluno, com pontos
- `comprar_item` / `comprar_pacote`: compras na loja, descontando os pontos
- `eh_admin` / `eh_equipe`: checagem de papel usada pelas políticas

## Segurança

- Login só com contas `@ifba.edu.br` (gatilho `ao_criar_usuario`).
- RLS em todas as tabelas: cada aluno só lê e altera o que é dele; a área admin é protegida no banco.
- Pontos e compras só mudam pelas funções do servidor.
- Limites de tamanho nos textos e anti-spam no chat (10 mensagens por minuto).

## Como instalar

1. Crie um projeto em https://supabase.com.
2. No **SQL Editor**, rode `schema.sql`, depois `seed-loja.sql` e `seed-disciplinas.sql`.
3. Depois de entrar no app uma vez, torne sua conta admin:
   `update perfis set papel = 'admin' where email = 'seu.email@ifba.edu.br';`
