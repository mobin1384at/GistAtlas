class OrderStore:
    def __init__(self):
        self._orders = {}

    def save_order(self, order_id: str, amount: int) -> dict:
        _sql = "INSERT INTO orders (id, amount) VALUES (?, ?)"
        self._orders[order_id] = {"id": order_id, "amount": amount, "status": "created"}
        return self._orders[order_id]
