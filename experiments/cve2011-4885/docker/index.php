<?php
// Endpoint mínimo: força o parse do corpo POST antes do script.
// O custo do ataque está no parser de variáveis do PHP, não neste código.
header('Content-Type: text/plain');
echo 'params=' . count($_POST) . ' pid=' . getmypid() . "\n";
