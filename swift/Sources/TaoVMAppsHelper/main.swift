// @author kongweiguang

// Entry point. No command-line arguments are accepted: the helper is driven
// exclusively by the framed control protocol on stdin, so it cannot be turned
// into a general-purpose launcher by a caller supplying paths or commands.

import Foundation

let runner = HelperRunner()
runner.run()
