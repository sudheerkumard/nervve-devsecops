// Original test sample for the Struts rules.
import com.opensymphony.xwork2.ActionSupport;
import com.opensymphony.xwork2.util.ValueStack;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SampleAction extends ActionSupport {
    private String name;
    public void setName(String n) { this.name = n; }

    public String eval(HttpServletRequest req, ValueStack stack) {
        String expr = req.getParameter("expr");
        // ruleid: nervve.struts.request-value-evaluated-as-ognl
        Object v = stack.findValue(expr);
        // ok: nervve.struts.request-value-evaluated-as-ognl
        Object w = stack.findValue("user.name");
        return SUCCESS;
    }

    public void show(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String q = req.getParameter("q");
        // ruleid: nervve.struts.request-value-written-to-response
        resp.getWriter().write(q);
        // ok: nervve.struts.request-value-written-to-response
        resp.getWriter().write(StringEscapeUtils.escapeHtml4(q));
    }

    public void go(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String next = req.getParameter("next");
        // ruleid: nervve.struts.redirect-to-request-value
        resp.sendRedirect(next);
        // ok: nervve.struts.redirect-to-request-value
        resp.sendRedirect("/home");
    }
}
