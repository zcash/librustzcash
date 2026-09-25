`data_api::WalletRead::{get_wallet_summary, get_transparent_balances}` take a final `spend_authority: &SpendAuthority<AccountId>` argument, and report value that it does not authorize as watch-only.
