import pytest
from app.errors import ValidationError
from app.orders import OrderService
from app.storage import OrderStore

def test_create_order_valid():
    svc = OrderService(OrderStore())
    res = svc.create_order("ord-1", 100)
    assert res["status"] == "created"

def test_create_order_rejects_non_positive():
    svc = OrderService(OrderStore())
    with pytest.raises(ValidationError):
        svc.create_order("ord-2", 0)
