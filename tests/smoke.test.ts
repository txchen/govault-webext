import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
import PopupApp from "../entrypoints/popup/App.vue";

describe("popup", () => {
  it("mounts the popup with Reka UI and Lucide icon", () => {
    const wrapper = mount(PopupApp);
    expect(wrapper.find("h1").text()).toBe("GoVault");
    expect(wrapper.find("svg").exists()).toBe(true);
    expect(wrapper.find('[role="separator"]').exists()).toBe(true);
  });
});
