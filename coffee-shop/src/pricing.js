const CUSTOM_OPTIONS = {
  sizes: [
    { id: 'regular', label: 'Regular (350ml)', delta: 0 },
    { id: 'large', label: 'Large (475ml)', delta: 6000 },
    { id: 'jumbo', label: 'Jumbo (600ml)', delta: 10000 }
  ],
  temperatures: [
    { id: 'hot', label: 'Hot (Panas)', delta: 0 },
    { id: 'iced', label: 'Iced (Dingin)', delta: 2000 },
    { id: 'blended', label: 'Ice Blended', delta: 5000 }
  ],
  shots: [
    { id: 'single', label: 'Single Shot', delta: 0 },
    { id: 'double', label: 'Double Shot (+Extra Kick)', delta: 5000 },
    { id: 'ristretto', label: 'Ristretto (Sweet & Rich)', delta: 3000 },
    { id: 'decaf', label: 'Decaf Arabika', delta: 2000 }
  ],
  milks: [
    { id: 'fresh', label: 'Fresh Dairy Milk', delta: 0 },
    { id: 'oat', label: 'Oatside Oat Milk', delta: 8000 },
    { id: 'soy', label: 'Organic Soy Milk', delta: 6000 },
    { id: 'almond', label: 'Roasted Almond Milk', delta: 8000 },
    { id: 'none', label: 'Black / Tanpa Susu', delta: 0 }
  ],
  sweetness: [
    { id: '0', label: '0% (No Sugar)' },
    { id: '25', label: '25% (Less Sugar)' },
    { id: '50', label: '50% (Half Sweet)' },
    { id: '75', label: '75% (Normal)' },
    { id: '100', label: '100% (Extra Sweet)' }
  ],
  iceLevels: [
    { id: 'none', label: 'No Ice' },
    { id: 'less', label: 'Less Ice' },
    { id: 'normal', label: 'Normal Ice' },
    { id: 'extra', label: 'Extra Ice' }
  ],
  toppings: [
    { id: 'caramel_drizzle', label: 'Salted Caramel Drizzle', delta: 4000 },
    { id: 'brown_sugar_boba', label: 'Brown Sugar Boba', delta: 6000 },
    { id: 'whipped_cream', label: 'Chantilly Whipped Cream', delta: 5000 },
    { id: 'sea_salt_foam', label: 'Sea Salt Cheese Foam', delta: 6000 },
    { id: 'vanilla_syrup', label: 'Madagascar Vanilla Syrup', delta: 4000 },
    { id: 'hazelnut_syrup', label: 'Roasted Hazelnut Syrup', delta: 4000 },
    { id: 'espresso_jelly', label: 'Coffee Jelly Cubes', delta: 5000 }
  ]
};

const EWALLET_PROVIDERS = ['QRIS', 'GoPay', 'OVO', 'DANA', 'ShopeePay'];

function findOption(list, id, fallbackId) {
  return list.find((o) => o.id === id) || list.find((o) => o.id === fallbackId) || list[0];
}

function computeCustomItemPrice(basePrice, customizable, customInput = {}) {
  if (!customizable) {
    return {
      unitPrice: basePrice,
      customizationSummary: 'Standard (Original)',
      normalizedCustom: null
    };
  }

  const size = findOption(CUSTOM_OPTIONS.sizes, customInput.size, 'regular');
  const temp = findOption(CUSTOM_OPTIONS.temperatures, customInput.temperature, 'iced');
  const shot = findOption(CUSTOM_OPTIONS.shots, customInput.shot, 'single');
  const milk = findOption(CUSTOM_OPTIONS.milks, customInput.milk, 'fresh');
  const sweet = findOption(CUSTOM_OPTIONS.sweetness, String(customInput.sweetness ?? '75'), '75');
  const ice = temp.id === 'hot'
    ? { id: 'none', label: 'No Ice (Hot)' }
    : findOption(CUSTOM_OPTIONS.iceLevels, customInput.iceLevel, 'normal');

  const toppingIds = Array.isArray(customInput.toppings) ? [...new Set(customInput.toppings)] : [];
  const chosenToppings = toppingIds
    .map((tid) => CUSTOM_OPTIONS.toppings.find((t) => t.id === tid))
    .filter(Boolean);

  const toppingDelta = chosenToppings.reduce((sum, t) => sum + t.delta, 0);
  const unitPrice = basePrice + size.delta + temp.delta + shot.delta + milk.delta + toppingDelta;
  const note = typeof customInput.note === 'string' ? customInput.note.trim().slice(0, 120) : '';

  const parts = [size.label, temp.label, shot.label, milk.label, `Gula ${sweet.id}%`];
  if (temp.id !== 'hot') parts.push(ice.label);
  if (chosenToppings.length > 0) {
    parts.push(`Topping: ${chosenToppings.map((t) => t.label).join(', ')}`);
  }
  if (note) parts.push(`Catatan: ${note}`);

  return {
    unitPrice,
    customizationSummary: parts.join(' • '),
    normalizedCustom: {
      size: size.id,
      sizeLabel: size.label,
      temperature: temp.id,
      temperatureLabel: temp.label,
      shot: shot.id,
      shotLabel: shot.label,
      milk: milk.id,
      milkLabel: milk.label,
      sweetness: sweet.id,
      iceLevel: ice.id,
      toppings: chosenToppings.map((t) => t.id),
      toppingLabels: chosenToppings.map((t) => t.label),
      note
    }
  };
}

module.exports = {
  CUSTOM_OPTIONS,
  EWALLET_PROVIDERS,
  computeCustomItemPrice
};
