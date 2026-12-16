-- HyperCamp · matérias usadas nos desafios do Jogos.Esi.
-- Rode no SQL Editor do Supabase depois do schema.sql. Pode rodar de novo: não duplica.
-- Edite a lista com as matérias reais de cada curso e semestre do campus.

insert into public.disciplinas (nome, curso, semestre)
select v.nome, v.curso, v.semestre
from (values
  ('Algoritmos', 'ADS', 1),
  ('Programação Web', 'ADS', 3),
  ('Banco de Dados', 'ADS', 3),
  ('Redes de Computadores', 'ADS', 4)
) as v(nome, curso, semestre)
where not exists (
  select 1 from public.disciplinas d where d.nome = v.nome and d.curso = v.curso and d.semestre = v.semestre
);
