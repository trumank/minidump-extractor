use anyhow::{Context, Result};
use clap::Parser;
use minidump::*;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
struct Args {
    #[arg(help = "Path to the minidump file")]
    input: PathBuf,

    #[arg(help = "Output file path (filename used to find matching module)")]
    output: Option<PathBuf>,
}

fn print_available_modules(modules: &MinidumpModuleList) {
    println!("Available modules:");
    for module in modules.iter() {
        let base_address = module.raw.base_of_image;
        let size = module.raw.size_of_image as u64;
        let end_address = base_address + size;
        println!(
            "  0x{:X} - 0x{:X} ({} bytes) {}",
            base_address, end_address, size, module.name
        );
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    println!("Reading minidump from: {}", args.input.display());

    let dump = Minidump::read_path(&args.input).context("Failed to read minidump file")?;

    let modules = dump
        .get_stream::<MinidumpModuleList>()
        .context("Failed to get module list from minidump")?;

    let memory = dump.get_memory().unwrap_or_default();

    match args.output {
        Some(output_path) => {
            let target_module_name = output_path
                .file_name()
                .and_then(|s| s.to_str())
                .context("Invalid output filename")?;

            println!("Looking for module matching: {}", target_module_name);

            let mut found = false;
            for module in modules.iter() {
                let module_basename = module
                    .name
                    .split(['\\', '/'])
                    .next_back()
                    .unwrap_or(&module.name);

                if module_basename.eq_ignore_ascii_case(target_module_name) {
                    extract_module_to_file(module, &memory, &output_path)?;
                    println!(
                        "Extracted module: {} -> {}",
                        module.name,
                        output_path.display()
                    );
                    found = true;
                    break;
                }
            }

            if !found {
                println!("Module '{}' not found in minidump", target_module_name);
                print_available_modules(&modules);
            }
        }
        None => {
            // Extract main module to default location
            if let Some(module) = modules.main_module() {
                let module_basename = module
                    .name
                    .split(['\\', '/'])
                    .next_back()
                    .unwrap_or(&module.name);

                let output_path = args.input.with_file_name(module_basename);

                println!("Extracting main module to: {}", output_path.display());

                extract_module_to_file(module, &memory, &output_path)?;
                println!(
                    "Extracted main module: {} -> {}",
                    module.name,
                    output_path.display()
                );
            } else {
                println!("No main module found in minidump");
                print_available_modules(&modules);
                return Err(anyhow::anyhow!("No main module to extract"));
            }
        }
    }

    Ok(())
}

fn extract_module_to_file(
    module: &MinidumpModule,
    memory: &UnifiedMemoryList,
    output_path: &PathBuf,
) -> Result<()> {
    let base_address = module.raw.base_of_image;
    let size = module.raw.size_of_image as u64;
    let end_address = base_address + size;

    println!(
        "Module: {} (0x{:X} - 0x{:X}, {} bytes)",
        module.name, base_address, end_address, size
    );

    let module_data = extract_memory_region(memory, base_address, size)?;
    let pe_data = reconstruct_pe_file(&module_data, base_address)?;

    fs::write(output_path, &pe_data).context(format!(
        "Failed to write module to {}",
        output_path.display()
    ))?;

    Ok(())
}

fn extract_memory_region(
    memory: &UnifiedMemoryList,
    base_address: u64,
    size: u64,
) -> Result<Vec<u8>> {
    let end_address = base_address + size;
    let mut module_data = vec![0u8; size as usize];

    for mem_region in memory.by_addr() {
        let mem_base = mem_region.base_address();
        let mem_size = mem_region.size();
        let mem_end = mem_base + mem_size;

        if mem_base < end_address && mem_end > base_address {
            let overlap_start = mem_base.max(base_address);
            let overlap_end = mem_end.min(end_address);
            let overlap_size = overlap_end - overlap_start;

            if overlap_size > 0 {
                let mem_offset = overlap_start.saturating_sub(mem_base);
                let module_offset = overlap_start - base_address;

                let src_start = mem_offset as usize;
                let src_end = (mem_offset + overlap_size) as usize;
                let dst_start = module_offset as usize;
                let dst_end = (module_offset + overlap_size) as usize;

                if src_end <= mem_region.bytes().len() && dst_end <= module_data.len() {
                    module_data[dst_start..dst_end]
                        .copy_from_slice(&mem_region.bytes()[src_start..src_end]);
                }
            }
        }
    }

    Ok(module_data)
}

fn reconstruct_pe_file(memory_data: &[u8], _base_address: u64) -> Result<Vec<u8>> {
    if memory_data.len() < 0x40 {
        return Err(anyhow::anyhow!("Invalid PE: too small"));
    }

    let dos_header = &memory_data[0..64];
    let nt_offset = read_u32_le(memory_data, 0x3C)? as usize;

    if nt_offset + 248 > memory_data.len() {
        return Err(anyhow::anyhow!("Invalid PE: NT headers out of bounds"));
    }

    // NT Headers layout: PE signature (4) + COFF header (20) + Optional header (variable)
    let file_alignment = read_u32_le(memory_data, nt_offset + 56)?;
    let num_sections = read_u16_le(memory_data, nt_offset + 6)? as usize;
    let opt_header_size = read_u16_le(memory_data, nt_offset + 20)? as usize;

    // Section table starts after PE sig (4) + COFF header (20) + Optional header
    let section_table_offset = nt_offset + 24 + opt_header_size;
    let headers_end = align_up(
        section_table_offset + (num_sections * 40),
        file_alignment as usize,
    );

    let mut output = Vec::new();
    output.extend_from_slice(dos_header);
    output.extend_from_slice(&memory_data[64..section_table_offset]);

    let mut file_offset = headers_end;

    for i in 0..num_sections {
        let section_header_start = section_table_offset + (i * 40);
        if section_header_start + 40 > memory_data.len() {
            break;
        }

        let virtual_size = read_u32_le(memory_data, section_header_start + 8)? as usize;

        let size_of_raw_data = align_up(virtual_size, file_alignment as usize);

        output.extend_from_slice(&memory_data[section_header_start..section_header_start + 16]);
        write_u32_le(&mut output, size_of_raw_data as u32);
        write_u32_le(&mut output, file_offset as u32);
        output
            .extend_from_slice(&memory_data[section_header_start + 24..section_header_start + 40]);

        file_offset += size_of_raw_data;
    }

    while output.len() < headers_end {
        output.push(0);
    }

    for i in 0..num_sections {
        let section_header_start = section_table_offset + (i * 40);
        if section_header_start + 40 > memory_data.len() {
            break;
        }

        let virtual_address = read_u32_le(memory_data, section_header_start + 12)? as usize;
        let virtual_size = read_u32_le(memory_data, section_header_start + 8)? as usize;

        let size_of_raw_data = align_up(virtual_size, file_alignment as usize);

        if virtual_address + virtual_size <= memory_data.len() {
            let section_data = &memory_data[virtual_address..virtual_address + virtual_size];
            output.extend_from_slice(section_data);

            let padding = size_of_raw_data - virtual_size;
            output.extend(vec![0u8; padding]);
        } else {
            output.extend(vec![0u8; size_of_raw_data]);
        }
    }

    Ok(output)
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

fn read<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    if offset + N > data.len() {
        return Err(anyhow::anyhow!(
            "Read out of bounds: offset {offset} + {N} > {}",
            data.len()
        ));
    }
    Ok(data[offset..offset + N].try_into().unwrap())
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(read(data, offset)?))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(read(data, offset)?))
}

fn write_u32_le(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}
