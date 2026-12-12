<?php
namespace App\Services;

class PurchaseFormService {
    private array $activeForms = [];

    public function startForm(string $chatId, string $bookId): array {
        $this->activeForms[$chatId] = ['book_id' => $bookId, 'step' => 'confirm_qty'];
        return $this->activeForms[$chatId];
    }

    public function hasActiveForm(string $chatId): bool {
        return isset($this->activeForms[$chatId]);
    }

    public function getForm(string $chatId): ?array {
        return $this->activeForms[$chatId] ?? null;
    }
}
