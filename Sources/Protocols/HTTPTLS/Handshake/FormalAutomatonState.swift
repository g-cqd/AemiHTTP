//
//  FormalAutomatonState.swift
//  HTTPTLS
//
//  Protocol for formally verified finite-state automata whose transition tables and terminal
//  sets are generated from a single canonical specification (`docs/formal/specs/protocol_models.json`).
//

/// A state of a formally verified finite-state protocol automaton.
public protocol FormalAutomatonState: Sendable {
    /// Whether transitioning from `self` to `next` is permitted by the verified formal model.
    func canTransition(to next: Self) -> Bool
    /// Whether `self` is an absorbing terminal state from which no non-terminal state is reachable.
    var isTerminal: Bool { get }
}
