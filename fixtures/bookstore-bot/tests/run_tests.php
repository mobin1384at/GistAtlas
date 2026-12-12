<?php
require_once __DIR__ . '/../app/Contracts/MessengerClientInterface.php';
require_once __DIR__ . '/../app/Adapters/FakeMessengerClient.php';
require_once __DIR__ . '/../app/Jobs/RetireStaleMenuJob.php';
require_once __DIR__ . '/../app/Services/PurchaseFormService.php';
require_once __DIR__ . '/../app/Services/MenuRegistry.php';

function __($key) { return $key; }
function event($e) { return $e; }

use App\Adapters\FakeMessengerClient;
use App\Services\MenuRegistry;
use App\Services\PurchaseFormService;

$failures = [];
function assert_eq($actual, $expected, $name) {
    global $failures;
    if ($actual !== $expected) {
        $failures[] = "$name: expected " . json_encode($expected) . " got " . json_encode($actual);
    }
}

// 1. Replacement immediately retires old panel (fails on baseline!)
$client = new FakeMessengerClient();
$forms = new PurchaseFormService();
$reg = new MenuRegistry($client, $forms);
$p1 = $reg->publishMenu('chat-1', 'menu-v1');
$p2 = $reg->publishMenu('chat-1', 'menu-v2');
assert_eq(count($reg->activeMenus('chat-1')), 1, 'only_one_active_menu');
assert_eq($reg->activeMenus('chat-1')[0]['message_id'], $p2['message_id'], 'latest_menu_is_active');
assert_eq(count($client->deleted), 1, 'old_menu_deleted_immediately');

// 2. Stale callback rejected
$staleRejected = false;
try {
    $reg->handleCallback('chat-1', $p1['message_id']);
} catch (\RuntimeException $e) {
    $staleRejected = ($e->getMessage() === 'errors.stale_callback');
}
assert_eq($staleRejected, true, 'stale_callback_rejected');

// 3. Active purchase form preserved
$forms->startForm('chat-2', 'book-1');
$reg->publishMenu('chat-2', 'menu-v1');
$reg->publishMenu('chat-2', 'menu-v2');
assert_eq($forms->hasActiveForm('chat-2'), true, 'purchase_form_preserved');

// 4. External delete failure recorded honestly as recoverable
$client2 = new FakeMessengerClient();
$reg2 = new MenuRegistry($client2, new PurchaseFormService());
$reg2->publishMenu('chat-3', 'menu-a');
$client2->failNextDelete = true;
$reg2->publishMenu('chat-3', 'menu-b');
assert_eq(count($reg2->failedDeletions), 1, 'external_delete_failure_recorded');

if ($failures) {
    fwrite(STDERR, "FAILURES:\n- " . implode("\n- ", $failures) . "\n");
    exit(1);
}
echo "ALL_PHP_TESTS_PASSED (4/4)\n";
