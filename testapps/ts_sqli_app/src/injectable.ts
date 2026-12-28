export function Injectable(): ClassDecorator {
  return (target) => {
    Reflect.set(target, "injectable", true);
  };
}
