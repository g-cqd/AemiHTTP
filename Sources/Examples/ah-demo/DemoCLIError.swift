//
//  DemoCLIError.swift
//  ah-demo
//
//  CLI argument parsing errors for `ah-demo`.
//

/// Argument validation errors reported by ``AHDemoCLI``.
enum DemoCLIError: Error, CustomStringConvertible {
    case unknownCommand(String)
    case missingOption(String)
    case invalidOption(String, String)

    var description: String {
        switch self {
            case .unknownCommand(let name):
                "unknown demo '\(name)'"
            case .missingOption(let flag):
                "missing required option \(flag)"
            case .invalidOption(let flag, let value):
                "invalid value '\(value)' for \(flag)"
        }
    }
}
