<?php
namespace App\Providers;

use App\Adapters\FakeMessengerClient;
use App\Contracts\MessengerClientInterface;

class AppServiceProvider {
    public function register($app): void {
        $app->bind(MessengerClientInterface::class, FakeMessengerClient::class);
    }
}
