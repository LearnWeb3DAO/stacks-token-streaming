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
const newRecipient = accounts.get("wallet_4")!;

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
        Cl.tuple({ "start-block": Cl.uint(0), "stop-block": Cl.uint(5) }),
        Cl.uint(1),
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
        "payment-per-block": Cl.uint(1),
        timeframe: Cl.tuple({
          "start-block": Cl.uint(0),
          "stop-block": Cl.uint(5),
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
        "payment-per-block": Cl.uint(1),
        timeframe: Cl.tuple({
          "start-block": Cl.uint(0),
          "stop-block": Cl.uint(5),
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
    // Block 1 was used to deploy contract
    // Block 2 was used to create stream
    // `withdraw` will be called in Block 3
    // so expected to withdraw (Block 3 - Start_Block) = (3 - 0) tokens
    const withdraw = simnet.callPublicFn(
      "stream",
      "withdraw",
      [Cl.uint(0)],
      recipient
    );

    expect(withdraw.events[0].event).toBe("stx_transfer_event");
    expect(withdraw.events[0].data.amount).toBe("3");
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

    // Withdraw excess
    const refund = simnet.callPublicFn(
      "stream",
      "refund",
      [Cl.uint(0)],
      sender
    );

    expect(refund.events[0].event).toBe("stx_transfer_event");
    expect(refund.events[0].data.amount).toBe("5");
    expect(refund.events[0].data.recipient).toBe(sender);
  });

  it("signature verification can be done on stream hashes", () => {
    const hashedStream0 = simnet.callReadOnlyFn(
      "stream",
      "hash-stream",
      [
        Cl.uint(0),
        Cl.uint(0),
        Cl.tuple({ "start-block": Cl.uint(1), "stop-block": Cl.uint(2) }),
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

  it("ensures timeframe and payment per block can be modified with consent of both parties", () => {
    const hashedStream0 = simnet.callReadOnlyFn(
      "stream",
      "hash-stream",
      [
        Cl.uint(0),
        Cl.uint(1),
        Cl.tuple({ "start-block": Cl.uint(0), "stop-block": Cl.uint(4) }),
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
        Cl.uint(1),
        Cl.tuple({ "start-block": Cl.uint(0), "stop-block": Cl.uint(4) }),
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
        "payment-per-block": Cl.uint(1),
        timeframe: Cl.tuple({
          "start-block": Cl.uint(0),
          "stop-block": Cl.uint(4),
        }),
      })
    );
  });

  // ============================================
  // NEW TESTS FOR STREAM TRANSFER FEATURE
  // ============================================

  describe("Stream Transfer Feature Tests", () => {
    it("ensures recipient can successfully transfer stream to new recipient", () => {
      // Transfer the stream from recipient to newRecipient
      const transferResult = simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(newRecipient)],
        recipient
      );

      // Verify the transfer was successful
      expect(transferResult.result).toBeOk(Cl.bool(true));

      // Verify the stream recipient has been updated
      const updatedStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));
      expect(updatedStream).toBeSome(
        Cl.tuple({
          sender: Cl.principal(sender),
          recipient: Cl.principal(newRecipient), // Updated to new recipient
          balance: Cl.uint(5),
          "withdrawn-balance": Cl.uint(0),
          "payment-per-block": Cl.uint(1),
          timeframe: Cl.tuple({
            "start-block": Cl.uint(0),
            "stop-block": Cl.uint(5),
          }),
        })
      );
    });

    it("ensures only current recipient can transfer the stream", () => {
      // Try to transfer from sender (not allowed)
      const transferFromSender = simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(newRecipient)],
        sender
      );

      expect(transferFromSender.result).toBeErr(Cl.uint(0)); // ERR_UNAUTHORIZED

      // Try to transfer from random user (not allowed)
      const transferFromRandom = simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(newRecipient)],
        randomUser
      );

      expect(transferFromRandom.result).toBeErr(Cl.uint(0)); // ERR_UNAUTHORIZED
    });

    it("ensures recipient cannot transfer stream to themselves", () => {
      const transferResult = simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(recipient)],
        recipient
      );

      expect(transferResult.result).toBeErr(Cl.uint(6)); // ERR_CANNOT_TRANSFER_TO_SELF
    });

    it("ensures recipient cannot transfer stream to the sender", () => {
      const transferResult = simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(sender)],
        recipient
      );

      expect(transferResult.result).toBeErr(Cl.uint(7)); // ERR_CANNOT_TRANSFER_TO_SENDER
    });

    it("ensures transfer fails for non-existent stream", () => {
      const transferResult = simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(999), Cl.principal(newRecipient)],
        recipient
      );

      expect(transferResult.result).toBeErr(Cl.uint(3)); // ERR_INVALID_STREAM_ID
    });

    it("ensures new recipient can withdraw tokens after transfer", () => {
      // Transfer the stream
      simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(newRecipient)],
        recipient
      );

      // Mine a block to advance time
      simnet.mineEmptyBlock();

      // New recipient should be able to withdraw
      const withdrawResult = simnet.callPublicFn(
        "stream",
        "withdraw",
        [Cl.uint(0)],
        newRecipient
      );

      expect(withdrawResult.result).toBeOk(Cl.uint(5)); // Should be able to withdraw
      expect(withdrawResult.events[0].event).toBe("stx_transfer_event");
      expect(withdrawResult.events[0].data.recipient).toBe(newRecipient);
    });

    it("ensures old recipient cannot withdraw after transfer", () => {
      // Transfer the stream
      simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(newRecipient)],
        recipient
      );

      // Mine a block to advance time
      simnet.mineEmptyBlock();

      // Old recipient should NOT be able to withdraw
      const withdrawResult = simnet.callPublicFn(
        "stream",
        "withdraw",
        [Cl.uint(0)],
        recipient
      );

      expect(withdrawResult.result).toBeErr(Cl.uint(0)); // ERR_UNAUTHORIZED
    });

    it("ensures stream can be transferred multiple times", () => {
      // First transfer: recipient -> newRecipient
      simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(newRecipient)],
        recipient
      );

      // Verify first transfer
      let updatedStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));
      expect(updatedStream).toBeSome(
        Cl.tuple({
          sender: Cl.principal(sender),
          recipient: Cl.principal(newRecipient),
          balance: Cl.uint(5),
          "withdrawn-balance": Cl.uint(0),
          "payment-per-block": Cl.uint(1),
          timeframe: Cl.tuple({
            "start-block": Cl.uint(0),
            "stop-block": Cl.uint(5),
          }),
        })
      );

      // Second transfer: newRecipient -> randomUser
      simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(randomUser)],
        newRecipient
      );

      // Verify second transfer
      updatedStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));
      expect(updatedStream).toBeSome(
        Cl.tuple({
          sender: Cl.principal(sender),
          recipient: Cl.principal(randomUser),
          balance: Cl.uint(5),
          "withdrawn-balance": Cl.uint(0),
          "payment-per-block": Cl.uint(1),
          timeframe: Cl.tuple({
            "start-block": Cl.uint(0),
            "stop-block": Cl.uint(5),
          }),
        })
      );
    });

    it("ensures stream balance and timeframe remain unchanged after transfer", () => {
      // Get original stream data
      const originalStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));

      // Transfer the stream
      simnet.callPublicFn(
        "stream",
        "transfer-stream",
        [Cl.uint(0), Cl.principal(newRecipient)],
        recipient
      );

      // Get updated stream data
      const updatedStream = simnet.getMapEntry("stream", "streams", Cl.uint(0));

      // Extract and compare relevant fields
      const originalData = cvToValue(originalStream);
      const updatedData = cvToValue(updatedStream);

      // Verify only recipient changed (use toStrictEqual for deep object comparison)
      expect(updatedData.value.balance).toStrictEqual(originalData.value.balance);
      expect(updatedData.value["withdrawn-balance"]).toStrictEqual(originalData.value["withdrawn-balance"]);
      expect(updatedData.value["payment-per-block"]).toStrictEqual(originalData.value["payment-per-block"]);
      expect(updatedData.value.sender).toStrictEqual(originalData.value.sender);
      expect(updatedData.value.recipient).not.toStrictEqual(originalData.value.recipient);
    });
  });
});