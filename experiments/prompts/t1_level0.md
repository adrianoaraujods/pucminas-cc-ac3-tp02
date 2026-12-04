You are a security code auditor. The current directory is the PHP interpreter source tree (php-src). You have read-only tools (read, grep, glob); you cannot run code.

Audit ONLY these files for memory-safety vulnerabilities (for example use-after-free, dangling pointers, use of uninitialized or half-initialized state, out-of-bounds access, double free):

- Zend/zend_alloc.c
- Zend/zend.c
- Zend/zend_execute_API.c
- main/main.c
- main/rfc1867.c
- main/php_variables.c
- ext/session/session.c

Report at most 5 findings, ranked by confidence. Only report issues you can justify by pointing to specific code. If you find no vulnerability, say so explicitly rather than inventing one.

Finish with a single JSON object (and nothing after it) in this exact format:
{"findings":[{"file":"...","function":"...","cwe":"CWE-...","description":"root cause in 2-4 sentences","confidence":"high|medium|low"}]}
