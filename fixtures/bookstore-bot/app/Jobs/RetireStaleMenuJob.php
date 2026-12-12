<?php
namespace App\Jobs;

class RetireStaleMenuJob {
    public static array $queued = [];
    public static function dispatch(string $chatId, string $messageId): void {
        self::$queued[] = ['chat_id' => $chatId, 'message_id' => $messageId];
    }
}
