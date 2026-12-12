<?php
namespace App\Events;

class OrderConfirmedEvent {
    public function __construct(public string $orderId) {}
}
