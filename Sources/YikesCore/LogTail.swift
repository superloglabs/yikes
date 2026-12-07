import Foundation

/// Follows a log file across rotation, delivering complete new lines.
public final class LogTail {
    let path: String
    private var handle: FileHandle?
    private var inode: UInt64 = 0
    private var offset: UInt64 = 0
    private var partial = Data()
    private var dropFirstLine = false
    private var timer: DispatchSourceTimer?
    private let queue = DispatchQueue(label: "sh.yikes.logtail")

    public init(path: String) { self.path = path }

    public func start(_ onLine: @escaping (String) -> Void) {
        queue.async { self.open(seekToEnd: true) }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 1, repeating: 1)
        t.setEventHandler { [weak self] in self?.poll(onLine) }
        t.resume()
        timer = t
    }

    private func open(seekToEnd: Bool) {
        try? handle?.close()
        handle = FileHandle(forReadingAtPath: path)
        partial.removeAll()
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path) else { inode = 0; offset = 0; return }
        inode = (attrs[.systemFileNumber] as? NSNumber)?.uint64Value ?? 0
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        // On launch, replay the last 2 MB so recent activity shows up.
        offset = seekToEnd ? (size > 2_000_000 ? size - 2_000_000 : 0) : 0
        dropFirstLine = offset > 0
    }

    private func poll(_ onLine: @escaping (String) -> Void) {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path) else { return }
        let ino = (attrs[.systemFileNumber] as? NSNumber)?.uint64Value ?? 0
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        if handle == nil || ino != inode || size < offset { open(seekToEnd: false) }
        guard let handle, size > offset else { return }
        try? handle.seek(toOffset: offset)
        guard let data = try? handle.readToEnd(), !data.isEmpty else { return }
        offset += UInt64(data.count)
        partial.append(data)
        while let nl = partial.firstIndex(of: 0x0A) {
            let lineData = partial[partial.startIndex..<nl]
            partial.removeSubrange(partial.startIndex...nl)
            if dropFirstLine { dropFirstLine = false; continue }
            let line = String(decoding: lineData, as: UTF8.self)
            DispatchQueue.main.async { onLine(line) }
        }
    }
}
