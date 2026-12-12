export const ERROR_MESSAGES = {
  'OUT_OF_STOCK': 'Item is out of stock',
  'PAYMENT_TIMEOUT': 'Payment confirmation timed out',
};
export function mapApiError(code) {
  return ERROR_MESSAGES[code] || 'Unexpected checkout error';
}
