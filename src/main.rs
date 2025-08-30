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
    let module_base = module.raw.base_of_image;
    let size = module.raw.size_of_image as u64;
    let end_address = module_base + size;

    println!(
        "Module: {} (0x{:X} - 0x{:X}, {} bytes)",
        module.name, module_base, end_address, size
    );

    // First, try to read the PE header at the module base to get the actual image base
    let actual_base = match get_pe_image_base(memory, module_base) {
        Ok(image_base) => {
            if image_base != module_base {
                println!(
                    "Detected unpacked executable: module base 0x{:X}, PE image base 0x{:X}",
                    module_base, image_base
                );
                image_base
            } else {
                module_base
            }
        }
        Err(_) => {
            println!("Could not read PE header at module base, using module base address");
            module_base
        }
    };

    let pe_data = reconstruct_pe_from_sections(memory, actual_base)?;

    fs::write(output_path, &pe_data).context(format!(
        "Failed to write module to {}",
        output_path.display()
    ))?;

    Ok(())
}

fn get_pe_image_base(memory: &UnifiedMemoryList, module_base: u64) -> Result<u64> {
    // Read DOS header
    let dos_header = extract_page_data(memory, module_base, 64)?;
    let nt_offset = read_u32_le(&dos_header, 0x3C)? as u64;

    // Read NT headers (enough to get ImageBase)
    let nt_headers = extract_page_data(memory, module_base + nt_offset, 64)?;

    // Check if it's PE32 or PE32+
    let magic = read_u16_le(&nt_headers, 24)?; // OptionalHeader.Magic

    let image_base = match magic {
        0x10b => read_u32_le(&nt_headers, 24 + 28)? as u64, // PE32: ImageBase at offset 28
        0x20b => read_u64_le(&nt_headers, 24 + 24)?,        // PE32+: ImageBase at offset 24
        _ => return Err(anyhow::anyhow!("Invalid PE magic: 0x{:X}", magic)),
    };

    Ok(image_base)
}

fn extract_page_data(memory: &UnifiedMemoryList, address: u64, size: u64) -> Result<Vec<u8>> {
    let mut data = vec![0u8; size as usize];
    let request_end = address + size;
    let mut covered = false;

    // Iterate through all memory regions to find overlaps
    for mem_region in memory.by_addr() {
        let mem_base = mem_region.base_address();
        let mem_end = mem_base + mem_region.size();

        // Check if this memory region overlaps with our requested range
        if mem_base < request_end && mem_end > address {
            let overlap_start = mem_base.max(address);
            let overlap_end = mem_end.min(request_end);
            let overlap_size = overlap_end - overlap_start;

            if overlap_size > 0 {
                // Calculate offsets
                let mem_offset = overlap_start - mem_base;
                let data_offset = overlap_start - address;

                // Bounds check
                if mem_offset as usize + overlap_size as usize <= mem_region.bytes().len() {
                    let src_start = mem_offset as usize;
                    let src_end = src_start + overlap_size as usize;
                    let dst_start = data_offset as usize;
                    let dst_end = dst_start + overlap_size as usize;

                    if dst_end <= data.len() {
                        data[dst_start..dst_end]
                            .copy_from_slice(&mem_region.bytes()[src_start..src_end]);
                        covered = true;
                    }
                }
            }
        }
    }

    if covered {
        Ok(data)
    } else {
        Err(anyhow::anyhow!(
            "No memory regions found for address range 0x{:X} - 0x{:X}",
            address,
            request_end
        ))
    }
}

fn reconstruct_pe_from_sections(memory: &UnifiedMemoryList, base_address: u64) -> Result<Vec<u8>> {
    // First, read the DOS header and NT headers
    let dos_header = extract_page_data(memory, base_address, 64)?;
    let nt_offset = read_u32_le(&dos_header, 0x3C)? as u64;

    let nt_headers = extract_page_data(memory, base_address + nt_offset, 248)?;

    // Parse NT headers
    let num_sections = read_u16_le(&nt_headers, 6)? as usize;
    let opt_header_size = read_u16_le(&nt_headers, 20)? as usize;

    // Calculate section table offset and read section headers
    let section_table_offset = nt_offset + 24 + opt_header_size as u64;
    let section_table_size = (num_sections * 40) as u64;
    let section_headers = extract_page_data(
        memory,
        base_address + section_table_offset,
        section_table_size,
    )?;

    // Copy all headers first
    let headers_data = extract_page_data(
        memory,
        base_address,
        section_table_offset + section_table_size,
    )?;

    // Find the maximum file offset to determine output size
    let mut max_file_end = 0u32;
    for i in 0..num_sections {
        let section_header_start = i * 40;
        if section_header_start + 40 > section_headers.len() {
            continue;
        }

        let pointer_to_raw_data = read_u32_le(&section_headers, section_header_start + 20)?;
        let size_of_raw_data = read_u32_le(&section_headers, section_header_start + 16)?;

        if pointer_to_raw_data > 0 && size_of_raw_data > 0 {
            max_file_end = max_file_end.max(pointer_to_raw_data + size_of_raw_data);
        }
    }

    // Create output buffer sized to fit all sections
    let mut output = vec![0u8; max_file_end as usize];

    // Copy headers
    output[0..headers_data.len()].copy_from_slice(&headers_data);

    // Process each section
    for i in 0..num_sections {
        let section_header_start = i * 40;
        if section_header_start + 40 > section_headers.len() {
            break;
        }

        let virtual_address = read_u32_le(&section_headers, section_header_start + 12)? as u64;
        let virtual_size = read_u32_le(&section_headers, section_header_start + 8)? as u64;
        let pointer_to_raw_data =
            read_u32_le(&section_headers, section_header_start + 20)? as usize;
        let size_of_raw_data = read_u32_le(&section_headers, section_header_start + 16)? as usize;

        // Skip sections with no file data
        if pointer_to_raw_data == 0 || size_of_raw_data == 0 {
            continue;
        }

        println!(
            "Processing section {} at 0x{:X}, virtual size {}, file offset 0x{:X}, file size {}",
            i,
            base_address + virtual_address,
            virtual_size,
            pointer_to_raw_data,
            size_of_raw_data
        );

        // Extract section data from memory (use the smaller of virtual_size and size_of_raw_data)
        let data_size = std::cmp::min(virtual_size, size_of_raw_data as u64);
        let section_data = extract_page_data(memory, base_address + virtual_address, data_size)?;

        // Place section data at its original file offset
        if pointer_to_raw_data + section_data.len() <= output.len() {
            output[pointer_to_raw_data..pointer_to_raw_data + section_data.len()]
                .copy_from_slice(&section_data);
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

fn read_u64_le(data: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(read(data, offset)?))
}

fn write_u32_le(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}
