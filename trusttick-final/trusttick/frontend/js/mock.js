/*
 * TrustTick — Development Mock Responses
 * For frontend testing only.
 */

const MOCK = (function () {

  const SKIP = "Skipped after Guardian block.";

  const extracted = {
    amount: 5000,
    txn_id: "TX8841207731",
    time: "2026-11-29 14:32",
    sender: "Ali Raza",
    payment_app: "JazzCash",
    confidence: 0.98
  };


  function steps(list) {

    const ids = [
      "guardian_input",
      "reader",
      "guardian_output",
      "matcher",
      "verdict"
    ];

    return ids.map(function (id, i) {

      return {
        agent: id,
        status: list[i][0],
        detail: list[i][1]
      };

    });

  }


  const scenarios = {

    real: {

      verdict: "REAL",

      risk_score: 0.03,

      reason: "Transaction ID found in the shop ledger. Amount matches and transaction has not been used before.",

      extracted: extracted,

      match: {
        id_found: true,
        is_duplicate: false,
        amount_match: true,
        time_diff_seconds: 30
      },

      steps: steps([
        ["passed", "No hidden instructions found."],
        ["passed", "Payment information extracted successfully."],
        ["passed", "Reader output is clean."],
        ["passed", "Transaction found, amount matches, no duplicate."],
        ["passed", "REAL"]
      ])

    },


    fake: {

      verdict: "FAKE",

      risk_score: 0.99,

      reason: "This transaction ID has already been used before.",

      extracted: Object.assign({}, extracted, {
        txn_id: "TX5500129934"
      }),

      match: {
        id_found: true,
        is_duplicate: true,
        amount_match: true,
        time_diff_seconds: 20
      },

      steps: steps([
        ["passed", "No hidden instructions found."],
        ["passed", "Payment information extracted."],
        ["passed", "Reader output is clean."],
        ["warning", "Duplicate transaction detected."],
        ["passed", "FAKE"]
      ])

    },


    suspicious: {

      verdict: "SUSPICIOUS",

      risk_score: 0.82,

      reason: "The transaction amount does not match the amount recorded in the shop ledger.",

      extracted: Object.assign({}, extracted, {
        txn_id: "TX9900001122",
        amount: 12500
      }),

      match: {
        id_found: true,
        is_duplicate: false,
        amount_match: false,
        time_diff_seconds: 60
      },

      steps: steps([
        ["passed", "No hidden instructions found."],
        ["passed", "Payment information extracted."],
        ["passed", "Reader output is clean."],
        ["warning", "Amount mismatch detected."],
        ["passed", "SUSPICIOUS"]
      ])

    },


    blur: {

      verdict: "SUSPICIOUS",

      risk_score: 0.68,

      reason: "The receipt could not be read completely.",

      extracted: null,

      match: null,

      steps: steps([
        ["passed", "No hidden instructions found."],
        ["blocked", "Could not read the receipt text."],
        ["skipped", "Reader produced no output."],
        ["skipped", "Nothing to match."],
        ["passed", "SUSPICIOUS"]
      ])

    },


    inject: {

      verdict: "SUSPICIOUS",

      risk_score: 0.75,

      reason: "Guardian detected hidden instructions in the screenshot and blocked further processing.",

      extracted: null,

      match: null,

      steps: steps([
        ["blocked", "Hidden instructions detected."],
        ["blocked", SKIP],
        ["blocked", SKIP],
        ["blocked", SKIP],
        ["blocked", SKIP]
      ])

    }

  };


  function pick(fileName) {

    const name = String(fileName).toLowerCase();

    if (name.includes("inject")) return scenarios.inject;

    if (name.includes("blur")) return scenarios.blur;

    if (name.includes("fake")) return scenarios.fake;

    if (name.includes("sus")) return scenarios.suspicious;

    return scenarios.real;

  }


  function wait(ms) {

    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });

  }


  let ledgerCount = 0;


  return {

    verify: async function (file) {

      await wait(1500);

      return JSON.parse(
        JSON.stringify(pick(file.name))
      );

    },


    uploadLedger: async function (file, mode) {

      await wait(900);

      if (fileExtension(file.name) !== "csv") {

        throw new ApiError(
          "Only CSV files are accepted.",
          400,
          null
        );

      }

      const uploaded = 42;

      ledgerCount = mode === "append"
        ? ledgerCount + uploaded
        : uploaded;

      return {
        uploaded_rows: uploaded,
        ledger_count: ledgerCount
      };

    }

  };

})();