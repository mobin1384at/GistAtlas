<?php
use App\Controllers\BotController;
Route::post('/api/v1/reserve', [BotController::class, 'onReserveCallback'])->middleware('auth:buyer');
