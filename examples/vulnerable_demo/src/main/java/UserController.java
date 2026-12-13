@RestController
public class UserController {
  @GetMapping("/admin/panel")
  public String panel() { return "x"; }
  @GetMapping("/u/{id}")
  public User get(@PathVariable Long id) { return repo.findById(id).get(); }
  void q(Statement s, String n) throws Exception {
    s.executeQuery("SELECT * FROM u WHERE n='" + n + "'");
    if (n == "admin") { }
    try { x(); } catch (Exception e) { }
    e.printStackTrace();
  }
}
