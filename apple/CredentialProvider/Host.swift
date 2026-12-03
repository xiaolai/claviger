import SwiftUI

@main
struct ClavigerCredentialProviderHost: App {
    var body: some Scene {
        WindowGroup("Claviger Passwords") {
            Text("Enable Claviger Passwords in Password AutoFill settings.")
                .padding(28)
        }
        .windowResizability(.contentSize)
    }
}
