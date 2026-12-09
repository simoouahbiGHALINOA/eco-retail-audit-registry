use eco_retail_audit_registry::AuditRegistry;

fn main() {
    let mut registry = AuditRegistry::new();
    if let Err(error) = registry.append(
        1_798_761_600,
        "store-17:associate-4",
        "inventory-adjusted",
        "sku-8801",
        "delta=-2;reason=cycle-count",
    ) {
        eprintln!("audit append failed: {error:?}");
        std::process::exit(1);
    }

    match registry.verify() {
        Ok(()) => println!(
            "Verified {} retail audit event(s).",
            registry.entries().len()
        ),
        Err(error) => {
            eprintln!("audit verification failed: {error:?}");
            std::process::exit(1);
        }
    }
}
