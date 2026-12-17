import XCTest

@MainActor
final class MobileEditorUITests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
    }

    func testProtectedRename() throws {
        let (app, password) = try signIn()
        let original = "Claviger protected fixture"
        let renamed = "Mobile conditional rename"
        openItem(original, in: app)
        let edit = app.buttons["EditItem"]
        XCTAssertTrue(edit.waitForExistence(timeout: 10))
        edit.tap()

        let proof = app.secureTextFields["EditProof"]
        XCTAssertTrue(proof.waitForExistence(timeout: 10))
        enter("incorrect fixture password", into: proof)
        app.buttons["Verify Password"].tap()
        XCTAssertTrue(app.staticTexts["EditStatus"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.textFields["EditName"].exists)

        enter(password, into: proof)
        app.buttons["Verify Password"].tap()
        let name = app.textFields["EditName"]
        XCTAssertTrue(name.waitForExistence(timeout: 10))
        name.tap()
        name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: original.count))
        name.typeText(renamed)
        XCTAssertTrue(app.buttons["Save"].isEnabled)
        app.buttons["Save"].tap()
        XCTAssertTrue(app.navigationBars[renamed].waitForExistence(timeout: 15))

        app.buttons["ManageItem"].tap()
        XCTAssertTrue(app.navigationBars["Manage Item"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts[renamed].exists)
        XCTAssertFalse(app.staticTexts[original].exists)
    }

    func testProtectedPasswordChange() throws {
        let (app, proof) = try signIn()
        let title = "Claviger protected fixture"
        openItem(title, in: app)
        let edit = app.buttons["EditItem"]
        XCTAssertTrue(edit.waitForExistence(timeout: 10))
        edit.tap()
        let verify = app.buttons["Verify Password"]
        enter("incorrect fixture password", into: app.secureTextFields["EditProof"])
        verify.tap()
        XCTAssertTrue(app.staticTexts["EditStatus"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.secureTextFields["EditNewPassword"].exists)
        enter(proof, into: app.secureTextFields["EditProof"])
        verify.tap()
        let replacement = app.secureTextFields["EditNewPassword"]
        XCTAssertTrue(replacement.waitForExistence(timeout: 10))
        let initial = replacement.value as? String ?? ""
        XCTAssertTrue(initial.isEmpty || initial == "New password")
        XCTAssertFalse(app.buttons["Save"].isEnabled)
        enter("Synthetic Apple client password replacement", into: replacement)
        XCTAssertTrue(app.buttons["Save"].isEnabled)
        app.buttons["Save"].tap()
        XCTAssertTrue(replacement.waitForNonExistence(timeout: 25))
        XCTAssertTrue(app.navigationBars[title].waitForExistence(timeout: 10))
    }

    func testCreateNoteAndLogin() throws {
        try createItems([("Mobile created note", "Secure note"), ("Mobile created login", "Login")])
    }

    func testCreateCardAndIdentity() throws {
        try createItems([("Mobile created card", "Card"), ("Mobile created identity", "Identity")])
    }

    func testCreateLogin() throws {
        try createItems([("Mobile created login", "Login")])
    }

    func testCreateLoginWithMaskedPassword() throws {
        try createItems([("Mobile created login", "Login")], maskedEntry: true)
    }

    func testVaultHealthOnlineAndOffline() throws {
        let (app, password) = try signIn(remember: true)
        let health = app.buttons["VaultHealth"]
        let counts = app.staticTexts["HealthCount"]
        XCTAssertTrue(health.waitForExistence(timeout: 15))
        health.tap()
        XCTAssertTrue(counts.waitForExistence(timeout: 15))
        XCTAssertEqual(counts.label, "Passwords checked: 3")
        let report = app.descendants(matching: .any)["HealthReport"]
        XCTAssertTrue(report.buttons["Health reused A"].exists)
        XCTAssertTrue(report.buttons["Health reused B"].exists)
        XCTAssertTrue(report.buttons["Health short"].exists)
        XCTAssertFalse(report.buttons["Health protected"].exists)
        report.buttons["Health reused A"].tap()
        XCTAssertTrue(app.navigationBars["Health reused A"].waitForExistence(timeout: 10))
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(health.waitForExistence(timeout: 10))
        health.tap()
        XCTAssertTrue(counts.waitForExistence(timeout: 10))
        app.buttons["HealthLock"].tap()
        let unlock = app.buttons["Unlock"]
        XCTAssertTrue(unlock.waitForExistence(timeout: 10))
        XCTAssertFalse(counts.exists)
        XCTAssertFalse(health.exists)
        enter(password, into: app.secureTextFields["VaultPassword"])
        unlock.tap()
        XCTAssertTrue(health.waitForExistence(timeout: 15))
        health.tap()
        XCTAssertTrue(counts.waitForExistence(timeout: 10))
        XCTAssertEqual(counts.label, "Passwords checked: 3")
        XCTAssertTrue(app.staticTexts["Using the last synced vault."].exists)
    }

    func testVaultFiltersOnlineAndOffline() throws {
        let (app, password) = try signIn(remember: true)
        let favorite = app.staticTexts["Claviger conditional note contender"]
        let totp = app.staticTexts["Claviger TOTP fixture"]
        let folders = app.buttons["VaultFolders"]
        let filters = app.buttons["VaultFilters"]
        XCTAssertTrue(filters.waitForExistence(timeout: 25))
        chooseMenu("Claviger folder fixture", from: folders, in: app, submenu: "Folder")
        XCTAssertTrue(favorite.waitForExistence(timeout: 10))
        XCTAssertFalse(totp.exists)
        chooseMenu("Favorites", from: filters, in: app)
        XCTAssertTrue(favorite.exists)
        chooseMenu("Card", from: filters, in: app, submenu: "Item type")
        XCTAssertTrue(app.staticTexts["No matching items."].waitForExistence(timeout: 10))
        chooseMenu("All folders", from: folders, in: app, submenu: "Folder")
        chooseMenu("Favorites", from: filters, in: app)
        XCTAssertTrue(app.staticTexts["Claviger card fixture"].waitForExistence(timeout: 10))
        chooseMenu("Secure note", from: filters, in: app, submenu: "Item type")
        XCTAssertTrue(app.staticTexts["Claviger secure note fixture"].waitForExistence(timeout: 10))
        let search = app.searchFields.firstMatch
        if !search.isHittable { app.swipeDown() }
        enter("protected", into: search)
        XCTAssertTrue(app.staticTexts["No matching items."].waitForExistence(timeout: 10))
        XCUIDevice.shared.press(.home)
        XCTAssertTrue(app.wait(for: .runningBackground, timeout: 5) || app.state == .runningBackgroundSuspended)
        app.activate()
        enter(password, into: app.secureTextFields["VaultPassword"])
        app.buttons["Unlock"].tap()
        XCTAssertTrue(app.staticTexts["Offline snapshot"].waitForExistence(timeout: 15))
        XCTAssertTrue(totp.waitForExistence(timeout: 10))
        chooseMenu("No folder", from: folders, in: app, submenu: "Folder")
        chooseMenu("Login", from: filters, in: app, submenu: "Item type")
        XCTAssertTrue(totp.waitForExistence(timeout: 10))
        XCTAssertFalse(favorite.exists)
        XCTAssertFalse(app.staticTexts["Claviger card fixture"].exists)
    }

    private func chooseMenu(_ title: String, from trigger: XCUIElement, in app: XCUIApplication, submenu: String? = nil) {
        XCTAssertTrue(trigger.waitForExistence(timeout: 10))
        trigger.tap()
        let choice = app.buttons[title].firstMatch
        if !choice.exists, let submenu { app.buttons[submenu].firstMatch.tap() }
        XCTAssertTrue(choice.waitForExistence(timeout: 10))
        choice.tap()
    }

    private func createItems(_ fixtures: [(String, String)], maskedEntry: Bool = false) throws {
        let (app, _) = try signIn()
        for (name, type) in fixtures {
            openCreate(in: app)
            if type != "Secure note" {
                let kind = app.descendants(matching: .any)["CreateKind"].firstMatch
                XCTAssertTrue(kind.waitForExistence(timeout: 10))
                kind.tap()
                app.buttons[type].tap()
            }
            enter(name, into: app.textFields["CreateTitle"])
            let save = app.buttons["SaveNewItem"]
            switch type {
            case "Secure note":
                enter("Private synthetic note", into: app.descendants(matching: .any)["CreateNotes"].firstMatch)
            case "Login":
                XCTAssertFalse(save.isEnabled)
                enter("mobile-fixture-user", into: app.textFields["CreateUsername"])
                let value = maskedEntry ? "mobile-fixture-phrase" : "mobilefixturephrase"
                let toggle = app.buttons["ToggleCreatePassword"]
                let visiblePassword = app.textFields["CreatePassword"]
                let password = app.secureTextFields["CreatePassword"]
                if maskedEntry {
                    enter(value, into: password)
                    toggle.tap()
                } else {
                    toggle.tap()
                    enter(value, into: visiblePassword)
                }
                XCTAssertEqual(visiblePassword.value as? String, value)
                toggle.tap()
                XCTAssertTrue(password.waitForExistence(timeout: 10))
                XCTAssertNotEqual(password.value as? String, value)
                enter("https://claviger.invalid/login", into: app.textFields["CreateWebsite"])
                XCTAssertTrue(password.exists)
                XCTAssertNotEqual(password.value as? String, value)
            case "Card":
                XCTAssertFalse(save.isEnabled)
                let holder = app.textFields["CreatePersonal.cardholderName"]
                enter("Mobile Fixture", into: holder)
                XCTAssertEqual(holder.value as? String, "Mobile Fixture")
                let number = app.secureTextFields["CreatePersonal.number"]
                enter("4111111111111111", into: number)
                XCTAssertEqual((number.value as? String)?.count, 16, "The card number field did not accept all digits.")
            case "Identity":
                XCTAssertFalse(save.isEnabled)
                enter("Mobile", into: app.textFields["CreatePersonal.firstName"])
                enter("Fixture", into: app.textFields["CreatePersonal.lastName"])
            default: XCTFail("Unexpected fixture item type")
            }
            XCTAssertTrue(save.isEnabled, "The completed \(type) form could not be saved.")
            save.tap()
            acknowledgeSavedItem(in: app)
        }
    }

    func testRecoverUnconfirmedCreateAcrossLaunch() throws {
        let (app, password) = try signIn(remember: true)
        openCreate(in: app)
        let title = "Mobile recovered note"
        enter(title, into: app.textFields["CreateTitle"])
        enter("One synthetic write", into: app.descendants(matching: .any)["CreateNotes"].firstMatch)
        app.buttons["SaveNewItem"].tap()
        let syncInSheet = app.buttons["SyncAndRetryPendingTOTP"]
        XCTAssertTrue(syncInSheet.waitForExistence(timeout: 20))
        app.buttons["Cancel"].tap()
        let status = app.staticTexts["CreateStatus"]
        XCTAssertTrue(status.waitForExistence(timeout: 20))
        XCTAssertTrue(status.label.hasPrefix("Save unconfirmed"))
        XCTAssertFalse(app.buttons["CreateItem"].exists)

        app.terminate()
        app.launch()
        enter(password, into: app.secureTextFields["VaultPassword"])
        app.buttons["Unlock"].tap()
        XCTAssertTrue(status.waitForExistence(timeout: 15))
        XCTAssertTrue(status.label.hasPrefix("Save unconfirmed"))
        XCTAssertFalse(app.buttons["CreateItem"].exists)
        XCTAssertFalse(app.buttons["CheckCreate"].isEnabled)

        app.buttons["Lock"].tap()
        app.buttons["Sign In Online"].tap()
        enter(password, into: app.secureTextFields["VaultPassword"])
        app.buttons["Sign In"].tap()
        acknowledgeSavedItem(in: app)
        let search = app.searchFields.firstMatch
        if !search.isHittable { app.swipeDown() }
        enter(title, into: search)
        XCTAssertTrue(app.staticTexts[title].waitForExistence(timeout: 10))
        XCTAssertEqual(app.staticTexts.matching(identifier: title).count, 1)
    }

    private func openCreate(in app: XCUIApplication) {
        let create = app.buttons["CreateItem"]
        XCTAssertTrue(create.waitForExistence(timeout: 25))
        create.tap()
        XCTAssertTrue(app.textFields["CreateTitle"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["SaveNewItem"].isEnabled)
    }

    private func acknowledgeSavedItem(in app: XCUIApplication) {
        let status = app.staticTexts["CreateStatus"]
        XCTAssertTrue(status.waitForExistence(timeout: 25))
        XCTAssertEqual(status.label, "Item saved")
        app.buttons["AcknowledgeCreate"].tap()
        XCTAssertTrue(status.waitForNonExistence(timeout: 10))
    }

    func testMultilineNotes() throws {
        let (app, _) = try signIn()
        let title = "Claviger secure note fixture"
        let lines = "iPad fixture note\nSecond line"
        openItem(title, in: app)
        app.buttons["EditItem"].tap()
        let name = app.textFields["EditName"]
        XCTAssertTrue(name.waitForExistence(timeout: 10))
        let notes = app.descendants(matching: .any)["EditNotes"].firstMatch
        XCTAssertTrue(notes.waitForExistence(timeout: 10))
        let clear = app.buttons["Clear Notes"]
        if clear.exists { clear.tap() }
        notes.tap()
        notes.typeText(lines)
        XCTAssertEqual(notes.value as? String, lines)
        app.buttons["Save"].tap()
        let field = app.descendants(matching: .any).matching(identifier: "VaultField.notes")
            .firstMatch
        let updated = NSPredicate { object, _ in
            guard let item = object as? XCUIElement, item.exists else { return false }
            let rendered = item.label + (item.value as? String ?? "")
            return rendered.contains("iPad fixture note") && rendered.contains("Second line")
        }
        let result = XCTWaiter.wait(for: [XCTNSPredicateExpectation(predicate: updated, object: field)], timeout: 15)
        XCTAssertEqual(result, .completed)
    }

    func testSharedCollectionProofAndOfflineOmission() throws {
        let (app, password) = try signIn(remember: true)
        let collection = app.buttons["VaultCollections"]
        XCTAssertTrue(collection.waitForExistence(timeout: 25))
        XCTAssertFalse(app.staticTexts["Claviger shared hidden"].exists)
        collection.tap()
        XCTAssertFalse(app.buttons["Claviger restricted collection"].exists)
        app.buttons["Claviger shared collection"].tap()
        XCTAssertFalse(app.staticTexts["Claviger card fixture"].exists)
        openItem("Claviger shared visible", in: app)
        XCTAssertFalse(app.buttons["EditItem"].exists)

        let reveal = app.buttons["RevealField.password"]
        XCTAssertTrue(reveal.waitForExistence(timeout: 10))
        reveal.tap()
        var confirmation = app.alerts["Verify master password"]
        enter("incorrect fixture password", into: confirmation.secureTextFields.firstMatch)
        confirmation.buttons["Verify Password"].tap()
        XCTAssertTrue(app.staticTexts["RevealStatus"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.staticTexts["fixture-shared-password"].exists)
        reveal.tap()
        confirmation = app.alerts["Verify master password"]
        enter(password, into: confirmation.secureTextFields.firstMatch)
        confirmation.buttons["Verify Password"].tap()
        let rendered = app.descendants(matching: .any)["VaultField.password"].firstMatch
        let unmasked = NSPredicate { object, _ in
            guard let field = object as? XCUIElement, field.exists else { return false }
            return (field.label + (field.value as? String ?? "")).contains("fixture-shared-password")
        }
        XCTAssertEqual(XCTWaiter.wait(for: [XCTNSPredicateExpectation(predicate: unmasked, object: rendered)], timeout: 10), .completed)
        let back = app.navigationBars.firstMatch.buttons.firstMatch
        back.tap()
        app.buttons["Lock"].tap()
        enter(password, into: app.secureTextFields["VaultPassword"])
        app.buttons["Unlock"].tap()
        XCTAssertTrue(app.staticTexts["Offline snapshot"].waitForExistence(timeout: 15))
        XCTAssertFalse(app.buttons["VaultCollections"].exists)
        XCTAssertFalse(app.staticTexts["Claviger shared visible"].exists)
    }

    func testSharedCollectionOnIPad() throws {
        let (app, _) = try signIn()
        let collections = app.buttons["VaultCollections"]
        XCTAssertTrue(collections.waitForExistence(timeout: 25))
        collections.tap()
        app.buttons["Claviger shared collection"].tap()
        XCTAssertFalse(app.staticTexts["Claviger card fixture"].exists)
        XCTAssertFalse(app.staticTexts["Claviger shared hidden"].exists)
        openItem("Claviger shared visible", in: app)
        XCTAssertTrue(app.buttons["RevealField.password"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["EditItem"].exists)
    }

    func testItemLifecycle() throws {
        let (app, password) = try signIn()
        let name = "Claviger protected fixture"
        openItem(name, in: app)
        let manage = app.buttons["ManageItem"]
        XCTAssertTrue(manage.waitForExistence(timeout: 10))
        manage.tap()

        let archive = app.buttons["Archive"]
        XCTAssertTrue(archive.waitForExistence(timeout: 10))
        archive.tap()
        func confirm(_ proof: String) {
            enter(proof, into: app.secureTextFields["LifecycleProof"])
            app.buttons["ConfirmLifecycle"].tap()
        }
        confirm("incorrect fixture proof")
        let status = app.staticTexts["LifecycleStatus"]
        XCTAssertTrue(status.waitForExistence(timeout: 20))
        XCTAssertEqual(status.label, "The master password was not accepted.")
        XCTAssertTrue(app.secureTextFields["LifecycleProof"].exists)
        confirm(password)

        let inactive = app.buttons["ArchiveTrash"]
        XCTAssertTrue(inactive.waitForExistence(timeout: 30))
        XCTAssertFalse(app.staticTexts[name].exists)
        inactive.tap()
        for title in ["Move to Trash", "Restore", "Unarchive"] {
            let action = app.buttons[title]
            XCTAssertTrue(action.waitForExistence(timeout: 30))
            XCTAssertTrue(app.staticTexts[name].exists)
            action.tap()
            confirm(password)
        }
        let done = app.buttons["Done"]
        XCTAssertTrue(done.waitForExistence(timeout: 30))
        XCTAssertFalse(app.buttons["Unarchive"].exists)
        XCTAssertFalse(app.buttons["Restore"].exists)
        done.tap()
        XCTAssertTrue(done.waitForNonExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts[name].waitForExistence(timeout: 30))
    }

    func testProtectedAttachmentThroughFilesPicker() throws {
        let (app, password) = try signIn()
        openItem("Claviger conditional note contender", in: app)
        let attachment = app.buttons["SaveAttachment.0"]
        XCTAssertTrue(attachment.waitForExistence(timeout: 15))
        if !attachment.isHittable { app.swipeUp() }
        attachment.tap()

        let pickerCancel = app.buttons.matching(NSPredicate(format: "label IN %@", ["Cancel", "Close"])).firstMatch
        if !pickerCancel.waitForExistence(timeout: 45) {
            let screenshot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
            screenshot.lifetime = .keepAlways
            add(screenshot)
            XCTFail("The system Files picker did not present its dismiss control.")
            return
        }
        pickerCancel.tap()
        XCTAssertTrue(pickerCancel.waitForNonExistence(timeout: 10))
        let confirmation = app.staticTexts["AttachmentConfirmation"]
        XCTAssertFalse(confirmation.exists)
        XCTAssertFalse(app.staticTexts["AttachmentStatus"].exists)

        attachment.tap()
        XCTAssertTrue(pickerCancel.waitForExistence(timeout: 30))
        let browse = app.buttons["Browse"].firstMatch
        if browse.isHittable { browse.tap() }
        let local = app.staticTexts.matching(NSPredicate(format: "label IN %@", ["On My iPhone", "On My iPad"])).firstMatch
        if local.isHittable { local.tap() }
        let open = app.buttons["Open"].firstMatch
        XCTAssertTrue(open.waitForExistence(timeout: 15), "Files picker controls: \(app.buttons.allElementsBoundByIndex.map(\.label))")
        XCTAssertTrue(open.isEnabled)
        open.tap()

        XCTAssertTrue(confirmation.waitForExistence(timeout: 15))
        let name = app.textFields["File name"]
        if !name.isHittable { app.swipeUp() }
        XCTAssertEqual(name.value as? String, "Protected attachment")
        name.tap()
        name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: "Protected attachment".count))
        name.typeText("claviger-files-picker-proof.bin")
        let save = app.buttons["ConfirmAttachmentSave"]
        XCTAssertFalse(save.isEnabled)
        enter(password, into: app.secureTextFields["Master password"])
        if !save.isHittable { app.swipeUp() }
        save.tap()
        let status = app.staticTexts["AttachmentStatus"]
        XCTAssertTrue(status.waitForExistence(timeout: 30))
        XCTAssertEqual(status.label, "Attachment saved.")
    }

    func testAttachmentUploadRecoversAcrossRelaunch() async throws {
        let (app, password) = try signIn()
        openItem("Claviger protected fixture", in: app)
        let add = app.buttons["AddAttachment"]
        let save = app.buttons["SaveAttachment.0"]
        XCTAssertFalse(save.exists)
        revealAttachmentControl(add, in: app)
        add.tap()
        let picker = app.buttons.matching(NSPredicate(format: "label IN %@", ["Cancel", "Close"])).firstMatch
        XCTAssertTrue(picker.waitForExistence(timeout: 30))
        picker.tap()
        XCTAssertTrue(picker.waitForNonExistence(timeout: 12))
        XCTAssertFalse(app.secureTextFields["AttachmentWriteProof"].exists)

        add.tap()
        XCTAssertTrue(picker.waitForExistence(timeout: 30))
        let prefix = "claviger-mobile-upload-proof"
        let file = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", prefix)).firstMatch
        if !file.waitForExistence(timeout: 5) {
            let browse = app.buttons["Browse"].firstMatch
            if browse.isHittable { browse.tap() }
            let location = app.staticTexts.matching(NSPredicate(format: "label IN %@", ["On My iPhone", "On My iPad"])).firstMatch
            if location.isHittable { location.tap() }
            #if !targetEnvironment(simulator)
            let fixtureFolder = app.staticTexts["Claviger"].firstMatch
            if !file.exists, fixtureFolder.waitForExistence(timeout: 8), fixtureFolder.isHittable {
                fixtureFolder.tap()
            }
            #endif
        }
        XCTAssertTrue(file.waitForExistence(timeout: 20))
        file.tap()
        let open = app.buttons["Open"].firstMatch
        if open.isHittable && open.isEnabled { open.tap() }

        sendAttachmentProof("incorrect fixture password", in: app)
        XCTAssertTrue(app.staticTexts["The master password was not accepted."].waitForExistence(timeout: 10))
        XCTAssertFalse(save.exists)
        try await dropAttachmentReply()
        sendAttachmentProof(password, in: app)
        expectUncertainAttachment(in: app)

        try reopenAttachmentAndRetry(app, password: password)
        XCTAssertTrue(app.staticTexts["Attachment uploaded."].waitForExistence(timeout: 30))
        XCTAssertTrue(save.waitForExistence(timeout: 20))
        XCTAssertFalse(app.buttons["RetryAttachmentChange"].exists)
    }

    func testAttachmentRemovalRecoversAcrossRelaunch() async throws {
        let (app, password) = try signIn()
        openItem("Claviger protected fixture", in: app)
        let remove = app.buttons["RemoveAttachment.0"]
        revealAttachmentControl(remove, in: app)
        remove.tap()
        try await dropAttachmentReply()
        sendAttachmentProof(password, in: app)
        expectUncertainAttachment(in: app)

        try reopenAttachmentAndRetry(app, password: password)
        XCTAssertTrue(app.staticTexts["Attachment removed."].waitForExistence(timeout: 30))
        XCTAssertTrue(app.buttons["SaveAttachment.0"].waitForNonExistence(timeout: 15))
        XCTAssertFalse(app.buttons["RetryAttachmentChange"].exists)
    }

    private func revealAttachmentControl(_ control: XCUIElement, in app: XCUIApplication) {
        XCTAssertTrue(control.waitForExistence(timeout: 20))
        for _ in 0..<4 where !control.isHittable { app.swipeUp() }
        XCTAssertTrue(control.isHittable)
    }

    private func sendAttachmentProof(_ password: String, in app: XCUIApplication) {
        let proof = app.secureTextFields["AttachmentWriteProof"]
        revealAttachmentControl(proof, in: app)
        enter(password, into: proof)
        let submit = app.buttons["ConfirmAttachmentWrite"]
        revealAttachmentControl(submit, in: app)
        XCTAssertTrue(submit.isEnabled)
        submit.tap()
    }

    private func dropAttachmentReply() async throws {
        let env = ProcessInfo.processInfo.environment
        #if !targetEnvironment(simulator)
        // The Mac arms the isolated proxy before each physical-device phase.
        XCTAssertEqual(env["CLAVIGER_EDITOR_TEST_ATTACHMENT_FAULT_ARMED"], "1")
        return
        #else
        let endpoint = try XCTUnwrap(env["CLAVIGER_EDITOR_TEST_SERVER"].flatMap(URL.init(string:)))
        XCTAssertEqual(endpoint.host, "localhost")
        var request = URLRequest(url: endpoint.appending(path: "fixture/fault/lost-attachment-response"))
        request.httpMethod = "POST"
        request.httpBody = Data()
        let (_, response) = try await URLSession.shared.data(for: request)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 204)
        #endif
    }

    private func expectUncertainAttachment(in app: XCUIApplication) {
        let status = app.staticTexts["AttachmentStatus"]
        XCTAssertTrue(app.staticTexts["The attachment change could not be confirmed. Retry the saved operation."].waitForExistence(timeout: 30),
                      status.exists ? status.label : "No attachment status.")
    }

    private func reopenAttachmentAndRetry(_ app: XCUIApplication, password: String) throws {
        app.terminate()
        _ = try signIn()
        openItem("Claviger protected fixture", in: app)
        let retry = app.buttons["RetryAttachmentChange"]
        revealAttachmentControl(retry, in: app)
        retry.tap()
        sendAttachmentProof(password, in: app)
    }

    private func signIn(remember: Bool = false) throws -> (XCUIApplication, String) {
        let env = ProcessInfo.processInfo.environment
        guard let server = env["CLAVIGER_EDITOR_TEST_SERVER"],
              let email = env["CLAVIGER_EDITOR_TEST_EMAIL"], email.hasSuffix("@claviger.invalid"),
              let password = env["CLAVIGER_EDITOR_TEST_PASSWORD"] else {
            throw XCTSkip("A disposable test vault is required.")
        }
        let app = XCUIApplication(bundleIdentifier: "pro.claviger.ios.fixture")
        #if targetEnvironment(simulator)
        guard server.hasPrefix("https://localhost:") else {
            XCTFail("Expected a loopback fixture.")
            throw TestConfigurationError.invalid
        }
        #else
        guard let ca = env["CLAVIGER_EDITOR_TEST_CA"], Data(base64Encoded: ca) != nil else {
            XCTFail("Expected a certificate for the physical-device fixture.")
            throw TestConfigurationError.invalid
        }
        app.launchEnvironment["CLAVIGER_EDITOR_TEST_CA"] = ca
        #endif
        app.launch()
        if remember {
            let option = app.switches["Enable offline unlock"]
            XCTAssertTrue(option.waitForExistence(timeout: 10))
            if (option.value as? String) == "0" {
                let edge = option.coordinate(withNormalizedOffset: CGVector(dx: 1, dy: 0.5))
                edge.withOffset(CGVector(dx: -min(25, option.frame.width / 2), dy: 0)).tap()
            }
            XCTAssertEqual(option.value as? String, "1")
        }
        enter(server, into: app.textFields["VaultServer"])
        enter(email, into: app.textFields["VaultEmail"])
        enter(password, into: app.secureTextFields["VaultPassword"])
        app.buttons["Sign In"].tap()
        return (app, password)
    }

    private enum TestConfigurationError: Error {
        case invalid
    }

    private func openItem(_ name: String, in app: XCUIApplication) {
        let row = app.staticTexts[name]
        XCTAssertTrue(row.waitForExistence(timeout: 30))
        if !row.isHittable { app.swipeUp() }
        row.tap()
    }

    private func enter(_ value: String, into element: XCUIElement) {
        XCTAssertTrue(element.waitForExistence(timeout: 10))
        element.tap()
        element.typeText(value)
    }
}
