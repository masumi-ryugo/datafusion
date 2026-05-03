// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

#![no_main]

use datafusion_sql::parser::DFParser;
use libfuzzer_sys::fuzz_target;

// Drives the public DataFusion SQL parser entry point with arbitrary UTF-8
// input. The parser walks an attacker-controlled token stream through the
// DataFusion-specific extensions on top of `sqlparser-rs`, so this target
// exercises both layers.
fuzz_target!(|data: &[u8]| {
    // The parser only accepts valid UTF-8; reject anything else early so
    // we don't waste budget exploring byte sequences the API would never
    // see in practice.
    let Ok(sql) = std::str::from_utf8(data) else {
        return;
    };

    // Cap input size so a multi-megabyte SQL string doesn't dominate the
    // per-iteration budget on a fuzzer that is still warming up.
    if sql.len() > 1 << 16 {
        return;
    }

    let _ = DFParser::parse_sql(sql);
});
