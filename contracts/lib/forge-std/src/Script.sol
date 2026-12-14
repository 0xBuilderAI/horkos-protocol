// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "./Test.sol";

/// @notice Minimal Script base (see the vendored-shim note in Test.sol).
///         Swap for real forge-std `Script` (with console2) before audit.
abstract contract Script {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
}
