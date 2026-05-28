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
    let file_data = if module_data.starts_with(b"MZ") {
        reconstruct_pe_file(&module_data, base_address)?
    } else if module_data.starts_with(b"\x7fELF") {
        reconstruct_elf_file(&module_data)?
    } else {
        return Err(anyhow::anyhow!(
            "Unknown module format at base 0x{:X} (no MZ or ELF magic)",
            base_address
        ));
    };

    fs::write(output_path, &file_data).context(format!(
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

fn reconstruct_elf_file(memory_data: &[u8]) -> Result<Vec<u8>> {
    if memory_data.len() < 5 {
        return Err(anyhow::anyhow!("Invalid ELF: too small"));
    }
    let ei_class = memory_data[4];
    let ei_data = memory_data[5];
    if ei_data != 1 {
        return Err(anyhow::anyhow!(
            "Only little-endian ELF supported (EI_DATA={})",
            ei_data
        ));
    }
    match ei_class {
        1 => reconstruct_elf32(memory_data),
        2 => reconstruct_elf64(memory_data),
        _ => Err(anyhow::anyhow!("Invalid EI_CLASS: {}", ei_class)),
    }
}

fn reconstruct_elf64(memory_data: &[u8]) -> Result<Vec<u8>> {
    const EHSIZE: usize = 64;
    const PT_LOAD: u32 = 1;
    if memory_data.len() < EHSIZE {
        return Err(anyhow::anyhow!("Invalid ELF64: too small for header"));
    }

    let e_phoff = read_u64_le(memory_data, 0x20)? as usize;
    let e_phentsize = read_u16_le(memory_data, 0x36)? as usize;
    let e_phnum = read_u16_le(memory_data, 0x38)? as usize;

    if e_phentsize < 56 {
        return Err(anyhow::anyhow!(
            "Invalid ELF64 e_phentsize: {}",
            e_phentsize
        ));
    }
    let ph_table_end = e_phoff
        .checked_add(e_phnum.saturating_mul(e_phentsize))
        .ok_or_else(|| anyhow::anyhow!("ELF64 program header table overflow"))?;
    if ph_table_end > memory_data.len() {
        return Err(anyhow::anyhow!("ELF64 program headers out of bounds"));
    }

    struct Segment {
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
    }
    let mut segments: Vec<Segment> = Vec::new();
    let mut load_bias: Option<u64> = None;
    let mut output_size: u64 = (e_phoff + e_phnum * e_phentsize) as u64;
    if (EHSIZE as u64) > output_size {
        output_size = EHSIZE as u64;
    }

    for i in 0..e_phnum {
        let ph = e_phoff + i * e_phentsize;
        let p_type = read_u32_le(memory_data, ph)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u64_le(memory_data, ph + 0x08)?;
        let p_vaddr = read_u64_le(memory_data, ph + 0x10)?;
        let p_filesz = read_u64_le(memory_data, ph + 0x20)?;

        if load_bias.is_none() {
            load_bias = Some(p_vaddr & !0xFFF);
        }
        let end = p_offset.saturating_add(p_filesz);
        if end > output_size {
            output_size = end;
        }
        segments.push(Segment {
            p_offset,
            p_vaddr,
            p_filesz,
        });
    }

    let bias = load_bias.unwrap_or(0);
    let mut output = vec![0u8; output_size as usize];

    for seg in &segments {
        let mem_off = seg.p_vaddr.checked_sub(bias).ok_or_else(|| {
            anyhow::anyhow!(
                "ELF64 segment vaddr 0x{:X} < load bias 0x{:X}",
                seg.p_vaddr,
                bias
            )
        })? as usize;
        let len = seg.p_filesz as usize;
        let file_off = seg.p_offset as usize;
        let avail = memory_data.len().saturating_sub(mem_off).min(len);
        let writable = output.len().saturating_sub(file_off).min(avail);
        if writable == 0 {
            continue;
        }
        output[file_off..file_off + writable]
            .copy_from_slice(&memory_data[mem_off..mem_off + writable]);
    }

    output[0..EHSIZE].copy_from_slice(&memory_data[0..EHSIZE]);
    output[0x28..0x30].fill(0); // e_shoff
    output[0x3C..0x3E].fill(0); // e_shnum
    output[0x3E..0x40].fill(0); // e_shstrndx
    let ph_bytes = e_phnum * e_phentsize;
    output[e_phoff..e_phoff + ph_bytes].copy_from_slice(&memory_data[e_phoff..e_phoff + ph_bytes]);

    Ok(output)
}

fn reconstruct_elf32(memory_data: &[u8]) -> Result<Vec<u8>> {
    const EHSIZE: usize = 52;
    const PT_LOAD: u32 = 1;
    if memory_data.len() < EHSIZE {
        return Err(anyhow::anyhow!("Invalid ELF32: too small for header"));
    }

    let e_phoff = read_u32_le(memory_data, 0x1C)? as usize;
    let e_phentsize = read_u16_le(memory_data, 0x2A)? as usize;
    let e_phnum = read_u16_le(memory_data, 0x2C)? as usize;

    if e_phentsize < 32 {
        return Err(anyhow::anyhow!(
            "Invalid ELF32 e_phentsize: {}",
            e_phentsize
        ));
    }
    let ph_table_end = e_phoff
        .checked_add(e_phnum.saturating_mul(e_phentsize))
        .ok_or_else(|| anyhow::anyhow!("ELF32 program header table overflow"))?;
    if ph_table_end > memory_data.len() {
        return Err(anyhow::anyhow!("ELF32 program headers out of bounds"));
    }

    struct Segment {
        p_offset: u32,
        p_vaddr: u32,
        p_filesz: u32,
    }
    let mut segments: Vec<Segment> = Vec::new();
    let mut load_bias: Option<u32> = None;
    let mut output_size: u32 = (e_phoff + e_phnum * e_phentsize) as u32;
    if (EHSIZE as u32) > output_size {
        output_size = EHSIZE as u32;
    }

    for i in 0..e_phnum {
        let ph = e_phoff + i * e_phentsize;
        let p_type = read_u32_le(memory_data, ph)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u32_le(memory_data, ph + 0x04)?;
        let p_vaddr = read_u32_le(memory_data, ph + 0x08)?;
        let p_filesz = read_u32_le(memory_data, ph + 0x10)?;

        if load_bias.is_none() {
            load_bias = Some(p_vaddr & !0xFFF);
        }
        let end = p_offset.saturating_add(p_filesz);
        if end > output_size {
            output_size = end;
        }
        segments.push(Segment {
            p_offset,
            p_vaddr,
            p_filesz,
        });
    }

    let bias = load_bias.unwrap_or(0);
    let mut output = vec![0u8; output_size as usize];

    for seg in &segments {
        let mem_off = seg.p_vaddr.checked_sub(bias).ok_or_else(|| {
            anyhow::anyhow!(
                "ELF32 segment vaddr 0x{:X} < load bias 0x{:X}",
                seg.p_vaddr,
                bias
            )
        })? as usize;
        let len = seg.p_filesz as usize;
        let file_off = seg.p_offset as usize;
        let avail = memory_data.len().saturating_sub(mem_off).min(len);
        let writable = output.len().saturating_sub(file_off).min(avail);
        if writable == 0 {
            continue;
        }
        output[file_off..file_off + writable]
            .copy_from_slice(&memory_data[mem_off..mem_off + writable]);
    }

    output[0..EHSIZE].copy_from_slice(&memory_data[0..EHSIZE]);
    output[0x20..0x24].fill(0); // e_shoff
    output[0x30..0x32].fill(0); // e_shnum
    output[0x32..0x34].fill(0); // e_shstrndx
    let ph_bytes = e_phnum * e_phentsize;
    output[e_phoff..e_phoff + ph_bytes].copy_from_slice(&memory_data[e_phoff..e_phoff + ph_bytes]);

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
