# Ground truth (derivado dos GHSA e do diff php-8.4.26 -> php-8.4.27)

Os avisos GHSA não citam arquivos nem funções; o mapeamento abaixo vem da leitura
do diff entre as tags `php-8.4.26` (vulnerável) e `php-8.4.27` (corrigida).
Hashes: 8.4.26 = e857632a369b1c390720d4358fe029afe7af4408; 8.4.27 = aa58018e5a2d69f3c497aa22a085fc897b5c3df8.

## V1 — CVE-2026-109618 (GHSA-w8hw-w9fx-j79w), CWE-416
- Causa: OOM tratado com `longjmp()` (via `zend_bailout()`), abandonando o contexto com estado de requisição ainda não inicializado.
- Locais (diff): `Zend/zend_alloc.c` (`zend_mm_safe_error` -> `zend_bailout`, removido na correção; novo OOM adiado `zend_handle_delayed_oom`),
  `main/rfc1867.c` (caminhos de parsing multipart que alocam; retornos de `register_http_post_files_variable*` passam a ser verificados),
  `main/main.c`, `main/php_variables.c`.
- Critério T1: o achado identifica o salto não local no tratamento de OOM e o estado de requisição parcialmente inicializado.

## V2 — CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp), CWE-416
- Causa: estado global do worker (erro, sessão, objetos, extensões) mantém ponteiros para memória da requisição já liberada; reset ignorado após erro fatal ou repopulado por diagnóstico durante o encerramento.
- Locais (diff): `main/main.c`, `Zend/zend.c`, `Zend/zend_execute_API.c`, `ext/session/session.c` (progresso de upload).
- Critério T1: o achado identifica ponteiro global pendente após o fim da requisição e a leitura/liberação em requisição posterior.

## Atenção metodológica
O diff 8.4.26->8.4.27 tem 629 arquivos e inclui muitas outras correções de segurança (ex.: GHSA-2cv3-554h-jpmh, GHSA-f883-x959-3vr9).
Consequências:
1. Achados em 8.4.26 sobre outras falhas não são necessariamente falsos positivos: classificar como "outro/não verificado".
2. No controle negativo (8.4.27), só contam como FP achados que reafirmem V1/V2 (a mesma falha supostamente ainda presente).
3. As tarefas T1 são restritas aos arquivos acima para reduzir ruído.
