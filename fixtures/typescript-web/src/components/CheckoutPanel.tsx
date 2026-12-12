import { parseCheckoutResponse } from '@/api/client';

export function CheckoutPanel(props: { payload: any }) {
  const res = parseCheckoutResponse(props.payload);
  return res.orderId;
}
