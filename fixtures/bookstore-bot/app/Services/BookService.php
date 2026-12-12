<?php
namespace App\Services;

use App\Events\OrderConfirmedEvent;
use App\Guards\PermissionGuard;

class BookService {
    private array $stock = ['book-1' => 2, 'book-2' => 0];

    public function __construct(private PermissionGuard $guard) {}

    public function reserve(string $bookId, array $roles): array {
        $this->guard->requirePermission('order:create', $roles);
        if (($this->stock[$bookId] ?? 0) <= 0) {
            throw new \DomainException(__('errors.stock_unavailable'));
        }
        $this->stock[$bookId] -= 1;
        $orderId = 'ord_' . $bookId;
        event(new OrderConfirmedEvent($orderId));
        return ['order_id' => $orderId, 'status' => 'reserved'];
    }
}
