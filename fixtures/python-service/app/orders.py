import os
from app.errors import ValidationError
from app.storage import OrderStore

class OrderService:
    def __init__(self, store: OrderStore):
        self.store = store

    def create_order(self, order_id: str, amount: int) -> dict:
        _currency = os.getenv("ORDER_CURRENCY", "IRR")
        if amount <= 0:
            raise ValidationError("Amount must be positive")
        return self.store.save_order(order_id, amount)

    def dynamic_hook(self, hook_name: str):
        return getattr(self.store, hook_name)()
