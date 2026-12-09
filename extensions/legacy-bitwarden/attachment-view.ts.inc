  protected attachmentState?: Extract<AttachmentReply, { status: "ready" }>;
  protected attachmentBusy = false;
  protected attachmentMessage = "";
  private attachmentEpoch = 0;

  private async refreshPilotAttachments(): Promise<void> {
    const id = this.cipher?.id;
    const epoch = ++this.attachmentEpoch;
    this.attachmentState = undefined;
    if (!id || this.cipher.organizationId || this.cipher.isArchived || this.cipher.isDeleted) return;
    const response = await BrowserApi.sendMessageWithResponse<{ result?: AttachmentReply }>(
      "pilotAttachments", { cipherId: id, mode: "status" },
    ).catch((): undefined => undefined);
    if (this.cipher?.id === id && epoch === this.attachmentEpoch && response?.result?.status === "ready") {
      this.attachmentState = response.result;
    }
  }

  protected choosePilotAttachment(input: HTMLInputElement): void {
    const file = input.files?.item(0);
    input.value = "";
    if (file) void this.changePilotAttachment("upload", file);
  }

  protected async changePilotAttachment(
    mode: Exclude<AttachmentMode, "status">, value?: File | string,
  ): Promise<void> {
    const id = this.cipher?.id;
    if (!id || !this.attachmentState || this.attachmentBusy || this.editorBusy) return;
    this.attachmentBusy = true;
    this.attachmentMessage = "";
    try {
      if (value instanceof File && value.size > 16 * 1024 * 1024 - 65) {
        this.attachmentMessage = "Choose a smaller attachment.";
        return;
      }
      let result: AttachmentReply | undefined;
      if (mode === "discard") {
        if (!window.confirm("Discard the local recovery record? The server change may already have committed.")) return;
        const response = await BrowserApi.sendMessageWithResponse<{ result?: AttachmentReply }>(
          "pilotAttachments", { cipherId: id, mode },
        );
        result = response?.result;
      } else {
        const verified = await this.passwordRepromptService.showPasswordPrompt(async (password) => {
          if (this.cipher?.id !== id) return false;
          let source: string | { name: string; data: string } | undefined = typeof value === "string" ? value : undefined;
          if (value instanceof File) {
            const bytes = new Uint8Array(await value.arrayBuffer());
            try {
              let binary = "";
              for (let start = 0; start < bytes.length; start += 8192) {
                binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
              }
              source = { name: value.name, data: btoa(binary) };
            } finally {
              bytes.fill(0);
            }
          }
          if (this.cipher?.id !== id) return false;
          const response = await BrowserApi.sendMessageWithResponse<{ result?: AttachmentReply }>(
            "pilotAttachments", { cipherId: id, mode, password, source },
          );
          result = response?.result;
          return result?.status !== "wrong-password";
        });
        if (!verified && result?.status !== "wrong-password") return;
      }
      if (this.cipher?.id !== id) return;
      await this.refreshPilotAttachments();
      switch (result?.status) {
        case "uploaded": this.attachmentMessage = "Attachment uploaded."; break;
        case "removed": this.attachmentMessage = "Attachment removed."; break;
        case "discarded": this.attachmentMessage = "Attachment recovery discarded."; break;
        case "wrong-password": this.attachmentMessage = "The master password did not match."; break;
        case "conflict": this.attachmentMessage = "The item changed. Review the saved attachment operation."; break;
        case "uncertain": this.attachmentMessage = "Attachment change unconfirmed. Retry the saved operation."; break;
        default: this.attachmentMessage = "Attachment changes are unavailable."; break;
      }
    } catch {
      if (this.cipher?.id !== id) return;
      await this.refreshPilotAttachments();
      this.attachmentMessage = "The attachment change could not be confirmed.";
    } finally {
      this.attachmentBusy = false;
    }
  }
