// ─── Configuration (only two values needed in GAS now) ───────────────────────
var BACKEND_URL = "https://YOUR_NGROK_SUBDOMAIN.ngrok-free.app/analyze";
var API_KEY     = "YOUR-API";


// ─── Main trigger ─────────────────────────────────────────────────────────────
function onGmailMessage(e) {
  try {
    var message     = GmailApp.getMessageById(e.gmail.messageId);
    var sender      = message.getFrom();
    var subject     = message.getSubject();
    var body        = message.getPlainBody();
    var attachments = message.getAttachments();

    if (!body || body.trim().length === 0) {
      return buildErrorCard("This email has no text body to analyze.");
    }

    // Compute attachment hashes here — GAS has the bytes, backend doesn't
    var attachmentHashes = [];
    for (var j = 0; j < Math.min(attachments.length, 3); j++) {
      try {
        attachmentHashes.push({
          name: attachments[j].getName(),
          hash: computeSha256(attachments[j].getBytes())
        });
      } catch (_) { /* skip unreadable attachment */ }
    }

    var payload = {
      sender:            sender,
      subject:           subject,
      body:              body,
      reply_to:          message.getHeader("Reply-To")             || "",
      auth_results:      message.getHeader("Authentication-Results") || "",
      urls:              extractUrls(body),
      attachment_hashes: attachmentHashes
    };

    var response;
    try {
      response = UrlFetchApp.fetch(BACKEND_URL, {
        method:             "post",
        contentType:        "application/json",
        payload:            JSON.stringify(payload),
        headers:            { "X-API-Key": API_KEY },
        muteHttpExceptions: true,
        followRedirects:    true
      });
    } catch (err) {
      return buildErrorCard("Backend unreachable — " + err.message);
    }

    var status = response.getResponseCode();
    if (status === 401) return buildErrorCard("Authentication failed — check API_KEY.");
    if (status === 503) return buildErrorCard("Model still loading — try again in a moment.");
    if (status !== 200) return buildErrorCard("Backend returned HTTP " + status + ".");

    var result;
    try { result = JSON.parse(response.getContentText()); }
    catch (_) { return buildErrorCard("Invalid response from backend."); }

    return buildResultCard(subject, result);

  } catch (err) {
    return buildErrorCard("Unexpected error: " + err.message);
  }
}


// ─── Result card ─────────────────────────────────────────────────────────────
function buildResultCard(subject, result) {
  var card = CardService.newCardBuilder();

  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Email Safety Check")
      .setSubtitle(subject ? subject.substring(0, 55) : "(no subject)")
      .setImageUrl("https://www.gstatic.com/images/branding/product/2x/gmail_2020q4_48dp.png")
  );

  // Verdict badge + score
  var sVerdict = CardService.newCardSection();
  sVerdict.addWidget(
    CardService.newTextParagraph().setText(
      "<b><font color='" + result.color + "'>" + result.emoji + "  " + result.label + "</font></b>"
    )
  );
  sVerdict.addWidget(
    CardService.newTextParagraph().setText(
      "<font color='#757575'>Maliciousness score: <b>" + result.score + " / 100</b></font>"
    )
  );
  card.addSection(sVerdict);

  // Plain-English explanation from GPT
  var sExplain = CardService.newCardSection().setHeader("What we found");
  sExplain.addWidget(CardService.newTextParagraph().setText(result.explanation));
  card.addSection(sExplain);

  // Action
  var sAction = CardService.newCardSection().setHeader("What to do");
  sAction.addWidget(
    CardService.newTextParagraph().setText(
      "<font color='" + result.color + "'><b>" + result.action + "</b></font>"
    )
  );
  card.addSection(sAction);

  // Footer
  var sFooter = CardService.newCardSection();
  sFooter.addWidget(
    CardService.newTextParagraph().setText(
      "<i><font color='#9E9E9E'>Checked by 5 independent security systems</font></i>"
    )
  );
  card.addSection(sFooter);

  return card.build();
}


// ─── Error card ───────────────────────────────────────────────────────────────
function buildErrorCard(msg) {
  var card = CardService.newCardBuilder();
  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Email Safety Check")
      .setSubtitle("Scan could not complete")
      .setImageUrl("https://www.gstatic.com/images/branding/product/2x/gmail_2020q4_48dp.png")
  );
  var section = CardService.newCardSection();
  section.addWidget(CardService.newTextParagraph().setText("⚠️  " + msg));
  section.addWidget(CardService.newTextParagraph().setText(
    "<i>Make sure the backend is running and ngrok is active, then reopen this email.</i>"
  ));
  card.addSection(section);
  return card.build();
}


// ─── Homepage trigger ─────────────────────────────────────────────────────────
function onHomepage(e) {
  var card = CardService.newCardBuilder();
  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Email Safety Check")
      .setSubtitle("Open any email to scan it")
      .setImageUrl("https://www.gstatic.com/images/branding/product/2x/gmail_2020q4_48dp.png")
  );
  var section = CardService.newCardSection();
  section.addWidget(CardService.newTextParagraph().setText(
    "This add-on automatically checks every email you open and explains the result in plain language — no tech knowledge needed.\n\n" +
    "Behind the scenes it runs:\n" +
    "• An AI phishing model\n" +
    "• Link safety checks (70+ security engines)\n" +
    "• Sender identity verification\n" +
    "• Domain age analysis\n" +
    "• Google Safe Browsing"
  ));
  card.addSection(section);
  return card.build();
}


// ─── Helpers ──────────────────────────────────────────────────────────────────
function extractUrls(text) {
  var matches = text.match(/https?:\/\/[^\s"'<>)\]]{1,500}/g) || [];
  var seen = {};
  return matches.filter(function(url) {
    if (seen[url]) return false;
    seen[url] = true;
    return true;
  });
}

function computeSha256(bytes) {
  var digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, bytes);
  return digest.map(function(b) {
    return ('0' + (b & 0xFF).toString(16)).slice(-2);
  }).join('');
}
