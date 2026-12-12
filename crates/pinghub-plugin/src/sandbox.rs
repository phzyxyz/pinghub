//! No WASI, imports, shared memory or ambient authority.
use anyhow::{ensure, Result};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};
type Metric = TypedFunc<(i32, f64, f64, f64, f64), f64>;
pub struct Machine {
    store: Store<StoreLimits>,
    metric: Metric,
}
impl Machine {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        let mut config = Config::default();
        // Portable loop dispatch also bounds native stack use in unoptimized builds.
        config
            .consume_fuel(true)
            .set_max_recursion_depth(64)
            .set_max_stack_height(256 * 1024);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, bytes)?;
        ensure!(module.imports().len() == 0, "Imports are not supported");
        let limits = StoreLimitsBuilder::new()
            .memory_size(16 * 1024 * 1024)
            .instances(1)
            .memories(1)
            .tables(1)
            .table_elements(4096)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&engine, limits);
        store.limiter(|s| s);
        store.set_fuel(500_000)?;
        let instance = Linker::new(&engine).instantiate_and_start(&mut store, &module)?;
        Ok(Self {
            metric: instance.get_typed_func(&store, "metric")?,
            store,
        })
    }
    pub fn metric(&mut self, index: i32, [a, b, c, d]: [f64; 4]) -> Result<f64> {
        Ok(self.metric.call(&mut self.store, (index, a, b, c, d))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // (func (export "metric") (param i32 f64 f64 f64 f64) (result f64) ...)
    fn module(body: &[u8]) -> Vec<u8> {
        let mut bytes=b"\0asm\x01\0\0\0\x01\x0a\x01\x60\x05\x7f\x7c\x7c\x7c\x7c\x01\x7c\x03\x02\x01\0\x07\x0a\x01\x06metric\0\0".to_vec();
        bytes.extend([10, body.len() as u8 + 4, 1, body.len() as u8 + 2, 0]);
        bytes.extend(body);
        bytes.push(11);
        bytes
    }
    #[test]
    fn sandbox_abi_and_instruction_budget() {
        let mut identity = Machine::new(&module(&[32, 1])).unwrap();
        assert_eq!(identity.metric(0, [9., 0., 0., 0.]).unwrap(), 9.);
        let mut spin = Machine::new(&module(&[3, 64, 12, 0, 11, 0])).unwrap();
        assert!(spin.metric(0, [0.; 4]).is_err());
        assert!(Machine::new(b"not wasm").is_err());
    }
}
