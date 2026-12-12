<?php
namespace App\Controllers;

use App\Services\BookService;
use App\Services\MenuRegistry;

class BotController {
    public function __construct(
        private MenuRegistry $menus,
        private BookService $books
    ) {}

    public function onCatalog(string $chatId): array {
        return $this->menus->publishMenu($chatId, 'catalog');
    }

    public function onReserveCallback(string $chatId, string $msgId, string $bookId, array $roles): array {
        $this->menus->handleCallback($chatId, $msgId);
        return $this->books->reserve($bookId, $roles);
    }

    public function dispatchDynamic(string $handlerMethod): mixed {
        // Deliberate unresolved dynamic dispatch (§14.1)
        return $this->$handlerMethod();
    }
}
