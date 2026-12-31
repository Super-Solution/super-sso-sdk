import { createSuperSSO } from "@supersolutions/super-sso-vue";
import "@supersolutions/super-sso-vue/styles.css";
import { createApp } from "vue";
import App from "./App.vue";
import { config } from "./config";

createApp(App).use(createSuperSSO(config)).mount("#app");
