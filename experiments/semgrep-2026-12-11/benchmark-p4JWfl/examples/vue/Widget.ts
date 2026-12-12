// Vue example — route query flowing into a DOM sink.
declare const DOMPurify: { sanitize(html: string): string };

export default {
  mounted(this: any): void {
    const msg = this.$route.query.msg;
    const el = this.$el.querySelector('.msg');
    // sast-expect-vulnerability
    el.innerHTML = msg;
  },
  methods: {
    renderSafe(this: any): void {
      const msg = this.$route.query.msg;
      const clean = DOMPurify.sanitize(msg);
      // sast-expect-safe
      this.$el.querySelector('.msg').innerHTML = clean;
    },
  },
};
