<?php
namespace App\Adapters;

use App\Contracts\MessengerClientInterface;

class FakeMessengerClient implements MessengerClientInterface {
    public array $deleted = [];
    public bool $failNextDelete = false;

    public function sendPanel(string $chatId, string $text): string {
        return 'msg_' . substr(md5($chatId . $text . count($this->deleted)), 0, 8);
    }

    public function deleteMessage(string $chatId, string $messageId): bool {
        if ($this->failNextDelete) {
            return false;
        }
        $this->deleted[] = [$chatId, $messageId];
        return true;
    }
}
