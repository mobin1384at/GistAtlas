import { mapApiError } from '../errors/errorMap.js';

export function parseCheckoutResponse(payload) {
  if (!payload.ok) {
    throw new Error(mapApiError(payload.error_code));
  }
  return { orderId: payload.order_id, total: payload.total };
}

export async function loadOptionalPlugin(name) {
  return import(name);
}
