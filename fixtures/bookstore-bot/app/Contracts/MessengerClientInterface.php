<?php
namespace App\Contracts;

interface MessengerClientInterface {
    public function sendPanel(string $chatId, string $text): string;
    public function deleteMessage(string $chatId, string $messageId): bool;
}
