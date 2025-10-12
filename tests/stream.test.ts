import {
  Cl,
  createStacksPrivateKey,
  cvToValue,
  signMessageHashRsv,
} from "@stacks/transactions";
import { beforeEach, describe, expect, it } from "vitest";

// `simnet` is a "simulation network" - a local, testing Stacks node for running our tests
const accounts = simnet.getAccounts();

// The identifiers of these wallets can be found in the `settings/Devnet.toml` config file
// You can also change the identifiers of these wallets in those files if you want
const sender = accounts.get("wallet_1")!;
const recipient = accounts.get("wallet_2")!;
const randomUser = accounts.get("wallet_3")!;

describe("test token streaming contract", () => {
  // Before each test is run, we want to create a stream
  // so we can run tests around different possible things to do with the stream
  beforeEach(() => {
    const result = simnet.callPublicFn(
      "stream",
      "stream-to",
      [
        Cl.principal(recipient),
        Cl.uint(5),
        Cl.tuple({ "start-day": Cl.uint(0), "end-day": Cl.uint(5) }), // Changed to day-based
        Cl.uint(1), // payment-per-day
      ],
      sender
    );

    expect(result.events[0].event).toBe("stx_transfer_event");
    expect(result.events[0].data.amount).toBe("5");
    expect(result.events[0].data.sender).toBe(sender);
  });

  it("ensures contract is initialized properly and stream is created", () => {
    const latestStreamId = simnet.getDataVar("stream", "latest-stream-id");
    expect(latestStreamId).toBeUint(1);

    const createdStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));
    expect(createdStream).toBeSome(
      Cl.tuple({
        sender: Cl.principal(sender),
        recipient: Cl.principal(recipient),
        balance: Cl.uint(5),
        "withdrawn-balance": Cl.uint(0),
        "payment-per-day": Cl.uint(1), // Changed from payment-per-block
        timeframe: Cl.tuple({
          "start-day": Cl.uint(0), // Changed from start-block
          "end-day": Cl.uint(5),   // Changed from stop-block
        }),
      })
    );
  });

  it("ensures stream can be refueled", () => {
    const result = simnet.callPublicFn(
      "stream",
      "refuel",
      [Cl.uint(0), Cl.uint(5)],
      sender
    );

    expect(result.events[0].event).toBe("stx_transfer_event");
    expect(result.events[0].data.amount).toBe("5");
    expect(result.events[0].data.sender).toBe(sender);

    const createdStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));
    expect(createdStream).toBeSome(
      Cl.tuple({
        sender: Cl.principal(sender),
        recipient: Cl.principal(recipient),
        balance: Cl.uint(10),
        "withdrawn-balance": Cl.uint(0),
        "payment-per-day": Cl.uint(1), // Changed from payment-per-block
        timeframe: Cl.tuple({
          "start-day": Cl.uint(0), // Changed from start-block
          "end-day": Cl.uint(5),   // Changed from stop-block
        }),
      })
    );
  });

  it("ensures stream cannot be refueled by random address", () => {
    const result = simnet.callPublicFn(
      "stream",
      "refuel",
      [Cl.uint(0), Cl.uint(5)],
      randomUser
    );

    expect(result.result).toBeErr(Cl.uint(0));
  });

  it("ensures recipient can withdraw tokens over time", () => {
    // Mine blocks to advance to day 1 (need 144+ blocks total)
    // Currently at block ~3, need to get to block 144+ to reach day 1
    for (let i = 0; i < 142; i++) {
      simnet.mineEmptyBlock();
    }

    // Now we should be at day 1, stream started at day 0
    // Expected withdrawal = (1 - 0) * 1 payment_per_day = 1 token
    const withdraw = simnet.callPublicFn(
      "stream",
      "withdraw",
      [Cl.uint(0)],
      recipient
    );

    expect(withdraw.events[0].event).toBe("stx_transfer_event");
    expect(withdraw.events[0].data.amount).toBe("1");
    expect(withdraw.events[0].data.recipient).toBe(recipient);
  });

  it("ensures non-recipient cannot withdraw tokens from stream", () => {
    const withdraw = simnet.callPublicFn(
      "stream",
      "withdraw",
      [Cl.uint(0)],
      randomUser
    );

    expect(withdraw.result).toBeErr(Cl.uint(0));
  });

  it("ensures sender can withdraw excess tokens", () => {
    // Block 3
    simnet.callPublicFn("stream", "refuel", [Cl.uint(0), Cl.uint(5)], sender);

    // Block 4 and 5
    simnet.mineEmptyBlock();
    simnet.mineEmptyBlock();

    // Claim tokens
    simnet.callPublicFn("stream", "withdraw", [Cl.uint(0)], recipient);

    // Mine more blocks to ensure we're past the end day
    // Need to mine enough blocks to reach day 6 (past end-day of 5)
    // Current block ~6, need to reach block 864 (6 days * 144 blocks) to be past day 5
    for (let i = 0; i < 860; i++) {
      simnet.mineEmptyBlock();
    }

    // Withdraw excess
    const refund = simnet.callPublicFn(
      "stream",
      "refund",
      [Cl.uint(0)],
      sender
    );

    expect(refund.events[0].event).toBe("stx_transfer_event");
    expect(refund.events[0].data.recipient).toBe(sender);
  });

  it("signature verification can be done on stream hashes", () => {
    const hashedStream0 = simnet.callReadOnlyFn(
      "stream",
      "hash-stream",
      [
        Cl.uint(0),
        Cl.uint(0), // new payment-per-day
        Cl.tuple({ "start-day": Cl.uint(1), "end-day": Cl.uint(2) }), // Changed to day-based
      ],
      sender
    );

    const hashAsHex = Buffer.from(hashedStream0.result.buffer).toString("hex");
    const signature = signMessageHashRsv({
      messageHash: hashAsHex,
      privateKey: createStacksPrivateKey(
        "7287ba251d44a4d3fd9276c88ce34c5c52a038955511cccaf77e61068649c17801"
      ),
    });

    const verifySignature = simnet.callReadOnlyFn(
      "stream",
      "validate-signature",
      [
        Cl.buffer(hashedStream0.result.buffer),
        Cl.bufferFromHex(signature.data),
        Cl.principal(sender),
      ],
      sender
    );

    expect(cvToValue(verifySignature.result)).toBe(true);
  });

  it("ensures timeframe and payment per day can be modified with consent of both parties", () => {
    const hashedStream0 = simnet.callReadOnlyFn(
      "stream",
      "hash-stream",
      [
        Cl.uint(0),
        Cl.uint(1), // new payment-per-day
        Cl.tuple({ "start-day": Cl.uint(0), "end-day": Cl.uint(4) }), // Changed to day-based
      ],
      sender
    );

    const hashAsHex = Buffer.from(hashedStream0.result.buffer).toString("hex");
    const senderSignature = signMessageHashRsv({
      messageHash: hashAsHex,
      // This private key is for the `sender` wallet - i.e. `wallet_1`
      // This can be found in the `settings/Devnet.toml` config file
      privateKey: createStacksPrivateKey(
        "7287ba251d44a4d3fd9276c88ce34c5c52a038955511cccaf77e61068649c17801"
      ),
    });

    simnet.callPublicFn(
      "stream",
      "update-details",
      [
        Cl.uint(0),
        Cl.uint(1), // payment-per-day
        Cl.tuple({ "start-day": Cl.uint(0), "end-day": Cl.uint(4) }), // Changed to day-based
        Cl.principal(sender),
        Cl.bufferFromHex(senderSignature.data),
      ],
      recipient
    );

    const updatedStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));
    expect(updatedStream).toBeSome(
      Cl.tuple({
        sender: Cl.principal(sender),
        recipient: Cl.principal(recipient),
        balance: Cl.uint(5),
        "withdrawn-balance": Cl.uint(0),
        "payment-per-day": Cl.uint(1), // Changed from payment-per-block
        timeframe: Cl.tuple({
          "start-day": Cl.uint(0), // Changed from start-block
          "end-day": Cl.uint(4),   // Changed from stop-block
        }),
      })
    );
  });
});
