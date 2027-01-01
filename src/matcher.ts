export type Side = 'BUY' | 'SELL';
export type OrderType = 'LIMIT' | 'MARKET';

export interface OrderInput {
  id: string;
  account: string;
  side: Side;
  type: OrderType;
  qty: number;
  priceTicks?: number;
}

export interface RestingOrder {
  id: string;
  account: string;
  side: Side;
  priceTicks: number;
  qty: number;
  seq: number;
}

export interface Trade {
  tradeId: string;
  seq: number;
  buyerOrderId: string;
  sellerOrderId: string;
  buyerAccount: string;
  sellerAccount: string;
  priceTicks: number;
  qty: number;
  notionalTicks: number;
}

export interface LedgerLeg {
  tradeId: string;
  account: string;
  asset: 'CASH' | 'BASE';
  direction: 'DEBIT' | 'CREDIT';
  amount: number;
}

export interface LedgerBalanceCheck {
  balanced: boolean;
  cashDebits: number;
  cashCredits: number;
  baseDebits: number;
  baseCredits: number;
  totalDebits: number;
  totalCredits: number;
}

export interface SubmitResult {
  orderId: string;
  status: 'FILLED' | 'PARTIAL' | 'RESTING' | 'UNFILLED';
  filledQty: number;
  remainingQty: number;
  avgPriceTicks: number | null;
  trades: Trade[];
  legs: LedgerLeg[];
  balance: LedgerBalanceCheck;
}

export interface BookSnapshot {
  bids: RestingOrder[];
  asks: RestingOrder[];
}

function assertPositiveSafeInt(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new RangeError(`${label} must be a positive safe integer, got ${value}.`);
  }
}

export function verifyLedgerBalance(
  legs: readonly LedgerLeg[]
): LedgerBalanceCheck {
  let cashDebits = 0;
  let cashCredits = 0;
  let baseDebits = 0;
  let baseCredits = 0;

  for (const leg of legs) {
    assertPositiveSafeInt(leg.amount, 'Ledger leg amount');
    if (leg.asset === 'CASH') {
      if (leg.direction === 'DEBIT') cashDebits += leg.amount;
      else cashCredits += leg.amount;
    } else if (leg.direction === 'DEBIT') {
      baseDebits += leg.amount;
    } else {
      baseCredits += leg.amount;
    }
  }

  const totalDebits = cashDebits + baseDebits;
  const totalCredits = cashCredits + baseCredits;

  return {
    balanced: cashDebits === cashCredits && baseDebits === baseCredits,
    cashDebits,
    cashCredits,
    baseDebits,
    baseCredits,
    totalDebits,
    totalCredits,
  };
}

export function createOrderBook() {
  const bids: RestingOrder[] = [];
  const asks: RestingOrder[] = [];
  const allTrades: Trade[] = [];
  const allLegs: LedgerLeg[] = [];
  const seenIds = new Set<string>();
  let nextSeq = 1;
  let nextTradeSeq = 1;

  function sortBids(): void {
    bids.sort((a, b) =>
      b.priceTicks !== a.priceTicks ? b.priceTicks - a.priceTicks : a.seq - b.seq
    );
  }

  function sortAsks(): void {
    asks.sort((a, b) =>
      a.priceTicks !== b.priceTicks ? a.priceTicks - b.priceTicks : a.seq - b.seq
    );
  }

  function canCross(order: OrderInput, resting: RestingOrder): boolean {
    if (order.type === 'MARKET') return true;
    const limit = order.priceTicks as number;
    return order.side === 'BUY'
      ? resting.priceTicks <= limit
      : resting.priceTicks >= limit;
  }

  function submit(order: OrderInput): SubmitResult {
    if (!order.id || seenIds.has(order.id)) {
      throw new RangeError(`Duplicate or empty order id: "${order.id}".`);
    }
    if (!order.account) {
      throw new RangeError('Order account must not be empty.');
    }
    assertPositiveSafeInt(order.qty, 'Order qty');

    if (order.type === 'LIMIT') {
      if (order.priceTicks === undefined) {
        throw new RangeError('LIMIT order requires priceTicks.');
      }
      assertPositiveSafeInt(order.priceTicks, 'Order priceTicks');
    } else if (order.priceTicks !== undefined) {
      throw new RangeError('MARKET order must not specify priceTicks.');
    }

    seenIds.add(order.id);
    const seq = nextSeq++;
    const opposite = order.side === 'BUY' ? asks : bids;
    const trades: Trade[] = [];
    const legs: LedgerLeg[] = [];

    let remaining = order.qty;
    let filledQty = 0;
    let totalNotional = 0;

    while (remaining > 0 && opposite.length > 0 && canCross(order, opposite[0])) {
      const maker = opposite[0];
      const fillQty = Math.min(remaining, maker.qty);
      const notionalTicks = fillQty * maker.priceTicks;

      if (!Number.isSafeInteger(notionalTicks)) {
        throw new RangeError('Trade notional overflowed safe integer range.');
      }

      const tradeSeq = nextTradeSeq++;
      const tradeId = `trd-${tradeSeq}`;
      const isBuy = order.side === 'BUY';
      const buyerOrderId = isBuy ? order.id : maker.id;
      const sellerOrderId = isBuy ? maker.id : order.id;
      const buyerAccount = isBuy ? order.account : maker.account;
      const sellerAccount = isBuy ? maker.account : order.account;

      const trade: Trade = {
        tradeId,
        seq: tradeSeq,
        buyerOrderId,
        sellerOrderId,
        buyerAccount,
        sellerAccount,
        priceTicks: maker.priceTicks,
        qty: fillQty,
        notionalTicks,
      };

      const tradeLegs: LedgerLeg[] = [
        { tradeId, account: sellerAccount, asset: 'CASH', direction: 'DEBIT', amount: notionalTicks },
        { tradeId, account: buyerAccount, asset: 'CASH', direction: 'CREDIT', amount: notionalTicks },
        { tradeId, account: buyerAccount, asset: 'BASE', direction: 'DEBIT', amount: fillQty },
        { tradeId, account: sellerAccount, asset: 'BASE', direction: 'CREDIT', amount: fillQty },
      ];

      trades.push(trade);
      legs.push(...tradeLegs);
      allTrades.push(trade);
      allLegs.push(...tradeLegs);

      remaining -= fillQty;
      maker.qty -= fillQty;
      filledQty += fillQty;
      totalNotional += notionalTicks;

      if (maker.qty === 0) opposite.shift();
    }

    if (remaining > 0 && order.type === 'LIMIT') {
      const resting: RestingOrder = {
        id: order.id,
        account: order.account,
        side: order.side,
        priceTicks: order.priceTicks as number,
        qty: remaining,
        seq,
      };
      if (order.side === 'BUY') {
        bids.push(resting);
        sortBids();
      } else {
        asks.push(resting);
        sortAsks();
      }
    }

    const status =
      remaining === 0
        ? 'FILLED'
        : filledQty > 0
          ? 'PARTIAL'
          : order.type === 'LIMIT'
            ? 'RESTING'
            : 'UNFILLED';

    return {
      orderId: order.id,
      status,
      filledQty,
      remainingQty: remaining,
      avgPriceTicks: filledQty > 0 ? Math.round(totalNotional / filledQty) : null,
      trades,
      legs,
      balance: verifyLedgerBalance(legs),
    };
  }

  function snapshot(): BookSnapshot {
    return {
      bids: bids.map((o) => ({ ...o })),
      asks: asks.map((o) => ({ ...o })),
    };
  }

  return {
    submit,
    snapshot,
    getTrades: (): Trade[] => allTrades.map((t) => ({ ...t })),
    getLegs: (): LedgerLeg[] => allLegs.map((l) => ({ ...l })),
  };
}
