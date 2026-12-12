<?php
use App\Controllers\BotController;
$bot->onCommand('/catalog', [BotController::class, 'onCatalog']);
$bot->onCallback('reserve:*', [BotController::class, 'onReserveCallback']);
