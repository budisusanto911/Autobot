<?php
declare(strict_types=1);

require_once __DIR__ . '/../sdks/php/GuardianClient.php';

use GuardianSuite\GuardianClient;

$coreUrl = $argv[1] ?? 'http://127.0.0.1:9090';
$client = new GuardianClient($coreUrl, 0.5);

// 1. Legitimate ownership check
$ok = $client->assertOwner('user_1', 'user_1', 'order', '/api/orders/1001');
if (!$ok['checked'] || !$ok['allowed'] || $ok['violation']) {
    fwrite(STDERR, "Expected legitimate PHP SDK check to pass\n");
    exit(1);
}

// 2. Ownership violation (IDOR) check
$bad = $client->assertOwner('user_1', 'user_2', 'order', '/api/orders/1002');
if ($bad['allowed'] || !$bad['violation'] || $bad['decision_card_id'] === '') {
    fwrite(STDERR, "Expected PHP SDK violation to be flagged and produce decision_card_id\n");
    exit(1);
}

// 3. Fail-open test against unreachable endpoint
$offline = new GuardianClient('http://127.0.0.1:1', 0.05);
$safe = $offline->assertOwner('user_1', 'user_2');
if ($safe['checked'] || !$safe['allowed']) {
    fwrite(STDERR, "Expected PHP SDK to fail-open when core is unreachable\n");
    exit(1);
}

echo "PHP SDK OK (decision_card={$bad['decision_card_id']})\n";
