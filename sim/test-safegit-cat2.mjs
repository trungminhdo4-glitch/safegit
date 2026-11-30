// test-safegit-cat2.mjs — scenario catalogue shard 2/3 (node --test runs shards in parallel).
import { registerCatalogue } from './scenarios.mjs';

registerCatalogue(1, 3);
