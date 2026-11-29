import { backends } from "./noise/testutil.ts";
import { interopSuite } from "./test-interop.ts";

interopSuite(...backends[1]);
