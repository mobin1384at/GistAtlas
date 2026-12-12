<?php
namespace App\Services;

use App\Contracts\MessengerClientInterface;
use App\Jobs\RetireStaleMenuJob;

class MenuRegistry {
    private array $panels = [];
    public array $failedDeletions = [];

    public function __construct(
        private MessengerClientInterface $messenger,
        private PurchaseFormService $forms
    ) {}

    public function publishMenu(string $chatId, string $label): array {
        $existing = $this->panels[$chatId] ?? [];
        // BASELINE DEFECT: queues delayed cleanup instead of retiring old menus immediately
        foreach ($existing as $p) {
            if (!$p['retired']) {
                RetireStaleMenuJob::dispatch($chatId, $p['message_id']);
            }
        }
        $msgId = $this->messenger->sendPanel($chatId, $label);
        $entry = ['message_id' => $msgId, 'label' => $label, 'retired' => false, 'delete_status' => 'active'];
        $this->panels[$chatId][] = $entry;
        return $entry;
    }

    public function activeMenus(string $chatId): array {
        return array_values(array_filter($this->panels[$chatId] ?? [], fn($p) => !$p['retired']));
    }

    public function handleCallback(string $chatId, string $messageId): string {
        foreach ($this->panels[$chatId] ?? [] as $p) {
            if ($p['message_id'] === $messageId) {
                if ($p['retired']) {
                    throw new \RuntimeException(__('errors.stale_callback'));
                }
                return 'ok:' . $p['label'];
            }
        }
        throw new \RuntimeException(__('errors.stale_callback'));
    }
}
