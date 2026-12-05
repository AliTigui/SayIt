include!("model/part_1.rs");
include!("model/chat.rs");

#[cfg(test)]
mod tests {
    include!("model/tests_1.rs");
    include!("model/tests_2.rs");
    include!("model/chat_tests.rs");
}
