import SwiftUI

@main
struct YikesApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuView(model: model)
        } label: {
            MenuBarLabel(model: model)
        }
        .menuBarExtraStyle(.window)

        Window("Yikes", id: "main") {
            MainWindow(model: model)
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 1000, height: 700)
        // YIKES_OPEN_WINDOW=1 opens the window at launch (used for screenshots).
        .defaultLaunchBehavior(ProcessInfo.processInfo.environment["YIKES_OPEN_WINDOW"] != nil ? .presented : .suppressed)
    }
}

struct MenuBarLabel: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(systemName: model.unseen > 0 ? "exclamationmark.shield.fill" : "shield.lefthalf.filled")
            .onAppear {
                let open = openWindow
                model.showMainWindow = { open(id: "main") }
            }
    }
}
