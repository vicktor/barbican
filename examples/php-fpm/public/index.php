<?php
header('Content-Type: application/json');
echo json_encode([
    'runtime' => PHP_SAPI,
    'php' => PHP_VERSION,
    'method' => $_SERVER['REQUEST_METHOD'],
    'hello' => $_GET['name'] ?? 'Barbican',
    'body_bytes' => strlen(file_get_contents('php://input')),
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), "\n";
