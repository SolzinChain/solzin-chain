use std::io::{self, IsTerminal, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use solzin_chain::wallet;

fn read_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() {
        return Err("A secure interactive terminal is required".into());
    }

    print!("{prompt}");
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut original) } != 0 {
        return Err("Cannot access terminal settings".into());
    }

    let mut hidden = original;
    hidden.c_lflag &= !libc::ECHO;

    if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &hidden) } != 0 {
        return Err("Cannot disable terminal echo".into());
    }

    let mut value = Zeroizing::new(String::new());
    let read_result = io::stdin().read_line(&mut value);
    let restore_result = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &original) };

    println!();

    if let Err(error) = read_result {
        value.zeroize();
        return Err(format!("Cannot read secret: {error}"));
    }

    if restore_result != 0 {
        value.zeroize();
        return Err("Cannot restore terminal settings".into());
    }

    while value.ends_with('\n') || value.ends_with('\r') {
        value.pop();
    }

    Ok(value)
}

fn parse_wallet_args(args: &[String]) -> Result<(&str, &Path), String> {
    let command = args.first().map(String::as_str)
        .ok_or("Usage: wallet create|import|address|accounts|addresses|add-account|add-address|select-account|select-address|remove-account|remove-address|change-password [file]")?;
    if args.len() > 2 {
        return Err("Too many arguments".into());
    }
    match command {
        "create" | "import" | "address" | "accounts" | "addresses" | "add-account"
        | "add-address" | "select-account" | "select-address" | "remove-account"
        | "remove-address" | "change-password" => {}
        _ => return Err("Unknown wallet command".into()),
    }
    let path = args
        .get(1)
        .map(Path::new)
        .unwrap_or_else(|| Path::new("solzin-wallet.dat"));
    Ok((command, path))
}

fn ensure_new_file(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err("Wallet file already exists; refusing to overwrite".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Cannot inspect wallet path: {error}")),
    }
}

fn read_new_password() -> Result<Zeroizing<String>, String> {
    let password = read_secret("New wallet password: ")?;
    if password.len() < 12 {
        return Err("Wallet password must contain at least 12 bytes".into());
    }

    let confirmation = read_secret("Confirm wallet password: ")?;
    if *password != *confirmation {
        return Err("Passwords do not match".into());
    }

    Ok(password)
}

fn read_bip39_passphrase() -> Result<Zeroizing<String>, String> {
    let passphrase = read_secret("BIP39 passphrase (leave empty if none): ")?;
    let confirmation = read_secret("Confirm BIP39 passphrase: ")?;

    if *passphrase != *confirmation {
        return Err("BIP39 passphrases do not match".into());
    }

    Ok(passphrase)
}

fn create_wallet(path: &Path) -> Result<(), String> {
    ensure_new_file(path)?;
    let password = read_new_password()?;
    let bip39_passphrase = read_bip39_passphrase()?;

    let mnemonic = wallet::mnemonic::generate_mnemonic().map_err(|e| e.to_string())?;
    let phrase = Zeroizing::new(mnemonic.to_string());

    let mut data = wallet::import_wallet(&phrase).map_err(|e| e.to_string())?;

    let account_id = *data
        .active_account_id()
        .ok_or("Wallet has no active account")?;

    let address = data
        .add_address(&account_id, &bip39_passphrase, None)
        .map_err(|e| e.to_string())?;

    wallet::storage::save_wallet_to_new_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("\nWallet created and encrypted.");
    println!("Recovery phrase (write it down and keep it offline):");
    println!("{}", phrase.as_str());
    println!("\nReceiving address: {address}");
    println!("Keep your BIP39 passphrase separately; it is not stored in the wallet file.");

    Ok(())
}

fn import_wallet(path: &Path) -> Result<(), String> {
    ensure_new_file(path)?;

    let phrase = read_secret("Enter the 12-word recovery phrase: ")?;
    let bip39_passphrase = read_bip39_passphrase()?;
    let password = read_new_password()?;

    let mut data = wallet::import_wallet(&phrase).map_err(|e| e.to_string())?;

    let account_id = *data
        .active_account_id()
        .ok_or("Wallet has no active account")?;

    let address = data
        .add_address(&account_id, &bip39_passphrase, None)
        .map_err(|e| e.to_string())?;

    wallet::storage::save_wallet_to_new_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("Wallet imported and encrypted.");
    println!("Receiving address: {address}");
    println!("Keep your BIP39 passphrase separately; it is not stored in the wallet file.");

    Ok(())
}

fn remove_address(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let mut data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;

    let account_id = *data
        .active_account_id()
        .ok_or("Wallet has no active account")?;

    let account = data
        .accounts
        .iter()
        .find(|account| account.id == account_id)
        .ok_or("Active account was not found")?;

    let input = read_secret("Address index: ")?;
    let address_index = input
        .parse::<u32>()
        .map_err(|_| "Address index must be a valid non-negative integer")?;

    let address = account
        .addresses
        .iter()
        .find(|address| address.address_index == address_index)
        .ok_or("Address was not found in the active account")?;

    println!(
        "Account ID: {}",
        account
            .id
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<String>()
    );
    println!("Account: {}", account.label.as_deref().unwrap_or("Unnamed"));
    println!("Address index: {}", address.address_index);
    println!(
        "Address label: {}",
        address.label.as_deref().unwrap_or("Unnamed")
    );

    let confirmation = read_secret("Type DELETE to confirm address removal: ")?;
    if confirmation.as_str() != "DELETE" {
        return Err("Address removal cancelled".to_string());
    }

    data.remove_address(&account_id, address_index)
        .map_err(|e| e.to_string())?;

    wallet::storage::save_wallet_to_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("Address removed and wallet saved.");
    Ok(())
}

fn remove_account(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let mut data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;

    let input = read_secret("Account ID (32 hexadecimal characters): ")?;
    if input.len() != 32 || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Account ID must contain exactly 32 hexadecimal characters".to_string());
    }

    let mut account_id = [0u8; 16];
    for (index, pair) in input.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| "Invalid account ID")?;
        account_id[index] = u8::from_str_radix(text, 16).map_err(|_| "Invalid account ID")?;
    }

    let account = data
        .accounts
        .iter()
        .find(|account| account.id == account_id)
        .ok_or("Account was not found")?;

    println!(
        "Account ID: {}",
        account
            .id
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<String>()
    );
    println!("Account index: {}", account.account_index);
    println!(
        "Account label: {}",
        account.label.as_deref().unwrap_or("Unnamed")
    );
    println!("Address count: {}", account.addresses.len());

    let confirmation = read_secret("Type DELETE to confirm account removal: ")?;
    if confirmation.as_str() != "DELETE" {
        return Err("Account removal cancelled".to_string());
    }

    data.remove_account(&account_id)
        .map_err(|e| e.to_string())?;

    wallet::storage::save_wallet_to_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("Account removed and wallet saved.");
    Ok(())
}

fn select_address(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let mut data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;

    let input = read_secret("Address index: ")?;
    let address_index = input
        .parse::<u32>()
        .map_err(|_| "Address index must be a valid non-negative integer")?;

    data.set_active_address(address_index)
        .map_err(|e| e.to_string())?;

    wallet::storage::save_wallet_to_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("Active address changed and wallet saved.");
    Ok(())
}

fn select_account(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let mut data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;

    let input = read_secret("Account ID (32 hexadecimal characters): ")?;
    if input.len() != 32 || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Account ID must contain exactly 32 hexadecimal characters".to_string());
    }

    let mut account_id = [0u8; 16];
    for (index, pair) in input.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| "Invalid account ID")?;
        account_id[index] = u8::from_str_radix(text, 16).map_err(|_| "Invalid account ID")?;
    }

    data.set_active_account(&account_id)
        .map_err(|e| e.to_string())?;

    wallet::storage::save_wallet_to_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("Active account changed and wallet saved.");
    Ok(())
}

fn add_address(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let mut data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;
    let passphrase = read_secret("BIP39 passphrase (leave empty if none): ")?;

    let account_id = *data
        .active_account_id()
        .ok_or("Wallet has no active account")?;

    let label_input = read_secret("New address label (leave empty for none): ")?;
    let label = if label_input.is_empty() {
        None
    } else {
        Some(label_input.to_string())
    };

    let address = data
        .add_address(&account_id, &passphrase, label)
        .map_err(|e| e.to_string())?;

    wallet::storage::save_wallet_to_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("New receiving address created and wallet saved:");
    println!("{address}");
    Ok(())
}

fn add_account(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let mut data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;

    let label_input = read_secret("New account label (leave empty for none): ")?;
    let label = if label_input.is_empty() {
        None
    } else {
        Some(label_input.to_string())
    };

    let account_id = data.add_account(label).map_err(|e| e.to_string())?;
    let account_index = data
        .accounts
        .iter()
        .find(|account| account.id == account_id)
        .map(|account| account.account_index)
        .ok_or("Created account was not found")?;

    wallet::storage::save_wallet_to_file(&data, &password, path).map_err(|e| e.to_string())?;

    println!("Account {account_index} created and wallet saved.");
    println!("The active account was not changed.");
    Ok(())
}

fn show_accounts(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;

    println!("Wallet accounts:");
    for account in &data.accounts {
        let active = data.active_account_id() == Some(&account.id);
        let label = account.label.as_deref().unwrap_or("Unnamed");
        let account_id = account
            .id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        println!(
            "Account {} | ID: {} | {} | {} address(es){}",
            account.account_index,
            account_id,
            label,
            account.addresses.len(),
            if active { " | ACTIVE" } else { "" }
        );
    }
    Ok(())
}

fn show_addresses(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;
    let passphrase = read_secret("BIP39 passphrase (leave empty if none): ")?;

    let account_id = data
        .active_account_id()
        .ok_or("Wallet has no active account")?;
    let account = data
        .accounts
        .iter()
        .find(|account| &account.id == account_id)
        .ok_or("Active account was not found")?;

    println!("Addresses for account {}:", account.account_index);
    for entry in &account.addresses {
        let address = data
            .derive_address(account_id, entry.address_index, &passphrase)
            .map_err(|e| e.to_string())?;
        let label = entry.label.as_deref().unwrap_or("Unnamed");
        let active = data.active_address_index() == Some(entry.address_index);
        println!(
            "Address {} | {} | {}{}",
            entry.address_index,
            label,
            address,
            if active { " | ACTIVE" } else { "" }
        );
    }

    if account.addresses.is_empty() {
        println!("No addresses in this account.");
    }
    Ok(())
}

fn show_address(path: &Path) -> Result<(), String> {
    let password = read_secret("Wallet password: ")?;
    let data =
        wallet::storage::load_wallet_from_file(&password, path).map_err(|e| e.to_string())?;
    let bip39_passphrase = read_secret("BIP39 passphrase (leave empty if none): ")?;

    let account_id = data
        .active_account_id()
        .ok_or("Wallet has no active account")?;
    let index = data
        .active_address_index()
        .ok_or("Wallet has no active address")?;

    let address = data
        .derive_address(account_id, index, &bip39_passphrase)
        .map_err(|e| e.to_string())?;

    println!("Active receiving address: {address}");
    Ok(())
}

fn change_password(path: &Path) -> Result<(), String> {
    let current_password = read_secret("Current wallet password: ")?;
    let new_password = read_new_password()?;

    wallet::storage::change_wallet_password(&current_password, &new_password, path)
        .map_err(|e| e.to_string())?;

    println!("Wallet password changed successfully");
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    let (command, path) = parse_wallet_args(args)?;

    match command {
        "create" => create_wallet(path),
        "import" => import_wallet(path),
        "address" => show_address(path),
        "accounts" => show_accounts(path),
        "add-account" => add_account(path),
        "add-address" => add_address(path),
        "select-account" => select_account(path),
        "select-address" => select_address(path),
        "remove-account" => remove_account(path),
        "remove-address" => remove_address(path),
        "change-password" => change_password(path),
        "addresses" => show_addresses(path),
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod cli_args_tests {
    use super::parse_wallet_args;
    use std::path::Path;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn rejects_empty_arguments() {
        assert!(parse_wallet_args(&[]).is_err());
    }

    #[test]
    fn accepts_supported_commands() {
        for command in [
            "create",
            "import",
            "address",
            "accounts",
            "addresses",
            "add-account",
            "add-address",
            "select-account",
            "select-address",
            "remove-account",
            "remove-address",
            "change-password",
        ] {
            let input = args(&[command]);
            let (parsed, path) = parse_wallet_args(&input).unwrap();
            assert_eq!(parsed, command);
            assert_eq!(path, Path::new("solzin-wallet.dat"));
        }
    }

    #[test]
    fn accepts_custom_wallet_path() {
        let input = args(&["address", "custom-wallet.dat"]);
        let (command, path) = parse_wallet_args(&input).unwrap();
        assert_eq!(command, "address");
        assert_eq!(path, Path::new("custom-wallet.dat"));
    }

    #[test]
    fn rejects_unknown_command() {
        assert!(parse_wallet_args(&args(&["restore"])).is_err());
    }

    #[test]
    fn rejects_extra_arguments() {
        assert!(parse_wallet_args(&args(&["address", "wallet.dat", "extra"])).is_err());
    }
}
