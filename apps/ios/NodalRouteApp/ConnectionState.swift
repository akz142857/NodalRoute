import Foundation

/// This is the state of NodalRoute's own manager, never a device-wide VPN indicator.
struct ConnectionState: Equatable, Sendable {
    enum Phase: String, Equatable, Sendable {
        case unknown, unavailable, absent, invalid, disabled, disconnected
        case connecting, connected, reconnecting, disconnecting
    }

    struct Session: Equatable, Sendable {
        let token: UUID
        let owner: UUID
        let generation: UUID
    }

    private(set) var phase: Phase = .unknown
    private(set) var session: Session?
    private(set) var verified: Session?
    private(set) var observation = UUID()

    // Invalidate prior evidence before awaiting a fresh preference read.
    mutating func begin() -> UUID {
        self = ConnectionState()
        return observation
    }

    mutating func observe(_ phase: Phase, session: Session? = nil, for request: UUID) {
        guard request == observation else { return }
        self.phase = phase
        self.session = session
        verified = nil
    }

    mutating func confirm(_ proof: Session, for request: UUID) {
        guard observation == request, phase == .connected, session == proof else { return }
        verified = proof
    }

    func validatesTraffic(for token: UUID) -> Bool {
        phase == .connected && verified?.token == token && verified == session
    }
}
