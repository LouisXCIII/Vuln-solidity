# Definitions

## BadRandomness
VULNERABLE if BOTH hold in the contract shown. (1) The function, itself or together with the callers and helpers shown, turns public chain data (blockhash of a past or current block, block.difficulty / prevrandao, block.timestamp, block.number, coinbase, gas values, msg.sender, counters or stored seeds that anybody can read) into a number used as if it were random. (2) That number decides something of value (a winner, prize, payout, token id, trait, rarity, order, fee, damage, who is taxed or burned), and somebody WITHOUT a special role can start or time the draw, so that they can compute the result beforehand, or make the transaction fail when they dislike it.
The function may be only a helper that produces the number: judge it by what its shown callers do with it. A check that the caller is not a contract, a "secret" nonce or salt stored on chain, or a whitelist open to ordinary users does not make it safe.
SAFE if any of these holds:
- only an owner, admin, operator, listed minter or other fixed role that the owner appoints can start every draw that uses the number;
- the number comes from an oracle (for example VRF), or from the hash of a block that did not exist yet when the player's stake or choice was fixed, and the player cannot start again or cancel. Expired hashes (older than 256 blocks): if anybody may finish the draw, a possible redraw after expiry does not count, because a winner will finish it in time; if only the player can finish their own draw and expiry gives a redraw, a refund or a better result than losing, it is VULNERABLE;
- the value is only returned by a view function that nothing in the contract uses, recorded, put in an event, or used as an identifier, nonce, domain value, checkpoint or proof check;
- it only seeds a public proof-of-work puzzle, where the work and not the seed decides who wins;
- nothing of value depends on it;
- the number is only stored, or handed to another contract, and nothing on the page shows that it decides something of value. Start the note of such an item with the word EXTERNAL. Names alone ("seed", "traits") are not proof.
A value that is both an identifier and an input to a draw is judged by the draw.
UNSURE only if none of these rules settles the item because code is missing from the page; name it.

## Timestamp
VULNERABLE if block.timestamp / now gates an outcome by exact ==/!= (not a "last update == now, skip" guard), or on a window of about 15 minutes or less where a block producer's few-second influence changes who wins or gets paid. Timestamp used as RANDOMNESS also counts here. NOT: deadlines, sale windows, vesting, lock-ups, cooldowns in hours/days, timestamps only recorded.
