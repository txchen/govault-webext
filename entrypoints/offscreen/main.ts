interface ClipboardWriteMessage {
  type: "offscreen/clipboard-write";
  text: string;
}

function isClipboardWriteMessage(message: unknown): message is ClipboardWriteMessage {
  return (
    typeof message === "object" &&
    message !== null &&
    (message as Record<string, unknown>).type === "offscreen/clipboard-write" &&
    typeof (message as Record<string, unknown>).text === "string"
  );
}

function writeToClipboard(text: string): void {
  const textarea = document.getElementById("clipboard-target") as HTMLTextAreaElement | null;
  if (!textarea) {
    throw new Error("Clipboard helper element is missing.");
  }
  textarea.value = text.length > 0 ? text : " ";
  textarea.focus();
  textarea.select();
  const copied = document.execCommand("copy");
  textarea.value = "";
  if (!copied) {
    throw new Error("Clipboard copy command failed.");
  }
}

browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.tab !== undefined || !isClipboardWriteMessage(message)) {
    return;
  }
  try {
    writeToClipboard(message.text);
    sendResponse({ ok: true });
  } catch (err) {
    sendResponse({
      ok: false,
      error: err instanceof Error ? err.message : "Clipboard write failed.",
    });
  }
});
