import SwiftUI

@main
struct ClavigerCredentialProviderHost: App {
    var body: some Scene {
        WindowGroup(NSLocalizedString("autofill.host.title", comment: "")) {
            Text(NSLocalizedString("autofill.host.instruction", comment: ""))
                .padding(CredentialProviderMetrics.hostPadding)
        }
        .windowResizability(.contentSize)
    }
}
