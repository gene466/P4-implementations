# syn-auth-full
這個方法的整個目錄都是由 `syn-auth-cookie` 複製過來,唯一的差別是:proxy 收到 SYN 後，直接回 SYN-ACK，預期對方會回 ACK，但對 ACK **不驗證 cookie**,直接登記來源 IP 進白名單並 reset。
這個機制下，如果攻擊者隨便送一個 ACK，就會被加進白名單，在送一次同來源的 SYN 就會被攻破。

其他一切(SYN-ACK 的產生、控制器、白名單 table、reset)都與 `syn-auth-cookie` 相同,
所以啟動方式照 `syn-auth-cookie` 的 README:一個終端開 `p4run --config p4app-modern.json`,
另一個終端開 `controller_py3.py`。 （跟 `syn-auth-cookie` 的 controller 一樣）

## 預期行為
- 下面的預期都實測過了
- 合法 client:與 `syn-auth-cookie` 相同,第一次 curl 被 reset,第二次 200 OK。
- 盲攻擊者:對任意偽造來源 X 送一個純 ACK(ack 隨便填)→ 控制器把 X 加進白名單
  → 之後來源 X 的 SYN 直接轉發到 server。`syn-auth-cookie` 在同樣情況下應該丟棄該 ACK。
