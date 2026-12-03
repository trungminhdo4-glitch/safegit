// test-safegit-cat1.mjs — scenario catalogue shard 1/3 (node --test runs shards in parallel).
import { registerCatalogue } from './scenarios.mjs';

registerCatalogue(0, 3);
