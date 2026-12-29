import Darwin

// Current process only. The OS may return a shorter structure on older systems.
struct MemorySample: Codable, Sendable, Equatable {
    let footprint: UInt64
    let resident: UInt64
    let peakResident: UInt64

    static func current() -> Self? {
        var info = task_vm_info_data_t()
        let capacity = MemoryLayout.size(ofValue: info) / MemoryLayout<integer_t>.size
        var length = mach_msg_type_number_t(capacity)
        let status = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: capacity) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &length)
            }
        }
        guard status == KERN_SUCCESS, info.phys_footprint > 0 else { return nil }
        return Self(footprint: info.phys_footprint, resident: info.resident_size, peakResident: info.resident_size_peak)
    }
}
