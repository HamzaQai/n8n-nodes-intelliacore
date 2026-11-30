import assert from "node:assert/strict";
import { Intelliacore } from "./dist/nodes/Intelliacore/Intelliacore.node.js";

const node = new Intelliacore();
assert.equal(node.description.name, "intelliacore");
assert.equal(node.description.usableAsTool, true);
const opProp = node.description.properties.find((p) => p.name === "operation");
assert.equal(opProp.options.length, 8, "Expected 8 built-in n8n operations");
console.log("n8n-nodes-intelliacore verified: 8 operations + usableAsTool=true");
